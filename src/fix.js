// supa-audit — generador de SQL de remediación (--fix-out).
//
// Escribe un archivo .sql con la remediación de los hallazgos, en tres
// niveles, y NUNCA toca la base: supa-audit no tiene --apply ni lo tendrá.
// El archivo es el punto de partida para que un humano lo revise.
//
//   1. Cambios directos: remediación inequívoca derivada del snapshot
//      (ENABLE RLS, FORCE RLS, REVOKE a anon, reconstrucción de políticas
//      sin service_role, GRANTs mínimos según los comandos de las políticas).
//   2. Reemplazos propuestos (COMENTADOS): para USING/WITH CHECK abiertos,
//      se propone DROP + CREATE acotado a la columna dueño — pero solo si
//      la tabla tiene una columna compatible con auth.uid() (user_id,
//      owner_id, author_id, created_by…). tenant_id NO sirve: su scope es
//      un claim del JWT, no el uid, así que sin columna uid no se propone
//      nada inventado: el hallazgo baja a revisión manual.
//   3. Revisión manual (comentada): todo lo demás, con su remedio sugerido
//      como comentario. Nada queda fuera del archivo en silencio.
//
// Los hallazgos "info" (patrones correctos) no se incluyen: no hay nada
// que remediar. Identificadores entre comillas dobles y calificados con el
// schema, para que el archivo corra tal cual en psql tras revisarlo.

const norm = (s) => (s ?? "").toString().trim().toLowerCase();
const isTrueExpr = (s) => norm(s) === "true";

// Columnas dueño compatibles con auth.uid(). tenant_id se excluye a
// propósito: auth.uid() = tenant_id compararía un uuid con un tenant y
// casi siempre sería falso (o peor, cierto para el tenant equivocado).
const UID_OWNER_COLUMNS = [
  "user_id",
  "owner_id",
  "author_id",
  "created_by",
  "profile_id",
  "account_id",
  "customer_id",
];

const q = (s) => `"${String(s).replaceAll('"', '""')}"`;
const qt = (schema, table) => `${q(schema)}.${q(table)}`;

function schemaOf(snapshot, row) {
  return row?.schema ?? snapshot.schema ?? "public";
}

/** Columna dueño uid de una tabla: de columns, o inferida de un
 *  auth.uid() = <col> que ya exista en sus políticas. */
export function detectUidColumn(snapshot, tableName) {
  const cols = (snapshot.columns ?? []).filter((c) => c.table === tableName);
  for (const cand of UID_OWNER_COLUMNS) {
    if (cols.some((c) => norm(c.column ?? c.name) === cand)) return cand;
  }
  for (const p of snapshot.policies ?? []) {
    if (p.table !== tableName) continue;
    for (const expr of [p.qual, p.withCheck]) {
      const m = /auth\.uid\(\)\s*=\s*"?([\w]+)"?/i.exec(expr ?? "");
      if (m && UID_OWNER_COLUMNS.includes(norm(m[1]))) return m[1];
    }
  }
  return null;
}

function policiesFor(snapshot, table) {
  return (snapshot.policies ?? []).filter((p) => p.table === table);
}

function grantsFor(snapshot, table, grantee) {
  return (snapshot.grants ?? []).filter(
    (g) => g.table === table && (!grantee || g.grantee === grantee)
  );
}

/** Quita una capa de paréntesis exteriores si envuelven toda la
 *  expresión (las expresiones de pg_policies suelen venir parentizadas;
 *  sin esto el USING saldría con doble paréntesis: válido pero feo). */
function unwrapParens(s) {
  let expr = (s ?? "").trim();
  while (expr.startsWith("(") && expr.endsWith(")")) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < expr.length; i++) {
      if (expr[i] === "(") depth++;
      else if (expr[i] === ")") depth--;
      if (depth === 0 && i < expr.length - 1) {
        wrapsWhole = false;
        break;
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    expr = expr.slice(1, -1).trim();
  }
  return expr;
}

/** Reconstruye un CREATE POLICY fiel a la política dada, opcionalmente
 *  con roles, USING o WITH CHECK sustituidos. Sin TO si no quedan roles. */
function createPolicySql(snapshot, p, { roles, qual, withCheck } = {}) {
  const useRoles = roles ?? p.roles ?? [];
  const useQual = qual !== undefined ? qual : p.qual;
  const useCheck = withCheck !== undefined ? withCheck : p.withCheck;
  const parts = [`CREATE POLICY ${q(p.name)} ON ${qt(schemaOf(snapshot, p), p.table)}`];
  if (norm(p.permissive) === "restrictive") parts.push("AS RESTRICTIVE");
  parts.push(`FOR ${p.cmd}`);
  if (useRoles.length) parts.push(`TO ${useRoles.map(q).join(", ")}`);
  if (norm(useQual)) parts.push(`USING (${unwrapParens(useQual)})`);
  if (norm(useCheck)) parts.push(`WITH CHECK (${unwrapParens(useCheck)})`);
  return parts.join(" ") + ";";
}

function dropPolicySql(snapshot, p) {
  return `DROP POLICY IF EXISTS ${q(p.name)} ON ${qt(schemaOf(snapshot, p), p.table)};`;
}

// Predicados espejo de checks.js para los hallazgos con propuesta.
const PROPOSED_MATCH = {
  "RLS-002": (p) =>
    norm(p.permissive) === "permissive" &&
    ["SELECT", "ALL"].includes(p.cmd) &&
    isTrueExpr(p.qual),
  "RLS-003": (p) =>
    norm(p.permissive) === "permissive" &&
    p.cmd === "ALL" &&
    isTrueExpr(p.qual),
  "RLS-004": (p) =>
    norm(p.permissive) === "permissive" &&
    ["INSERT", "UPDATE", "ALL"].includes(p.cmd) &&
    isTrueExpr(p.withCheck),
  // Sin USING, Postgres evalúa true (espejo de RLS-002/003). INSERT queda
  // fuera: USING no aplica a INSERT (ahí manda RLS-007 / WITH CHECK).
  "RLS-025": (p) =>
    norm(p.permissive) === "permissive" &&
    ["SELECT", "UPDATE", "DELETE", "ALL"].includes(p.cmd) &&
    !norm(p.qual),
  // Espejo de RLS-002/003 para escritura: USING (true) en UPDATE/DELETE
  // (ALL ya lo cubría RLS-003, pero el usuario que filtra solo RLS-026
  // no debe perderlo; el fix deduplica por política).
  "RLS-026": (p) =>
    norm(p.permissive) === "permissive" &&
    ["UPDATE", "DELETE", "ALL"].includes(p.cmd) &&
    isTrueExpr(p.qual),
  // Espejo de RLS-009 para escritura: WITH CHECK presente, no true y
  // sin mención al caller. El USING se respeta tal cual: en INSERT no
  // aplica y en UPDATE el hueco era solo el WITH CHECK.
  "RLS-027": (p) =>
    norm(p.permissive) === "permissive" &&
    ["INSERT", "UPDATE", "ALL"].includes(p.cmd) &&
    norm(p.withCheck) &&
    !isTrueExpr(p.withCheck) &&
    !mentionsCaller(p.withCheck),
  "RLS-007": (p) =>
    norm(p.permissive) === "permissive" &&
    ["INSERT", "ALL"].includes(p.cmd) &&
    !norm(p.withCheck) &&
    !isTrueExpr(p.qual),
  "RLS-008": (p) =>
    norm(p.permissive) === "permissive" &&
    ["UPDATE", "ALL"].includes(p.cmd) &&
    !norm(p.withCheck),
};

const PROPOSED_IDS = new Set(Object.keys(PROPOSED_MATCH));
const DIRECT_IDS = new Set(["RLS-001", "RLS-006", "RLS-014", "RLS-022", "RLS-024"]);
const CMD_PRIVS = {
  SELECT: ["SELECT"],
  INSERT: ["INSERT"],
  UPDATE: ["UPDATE"],
  DELETE: ["DELETE"],
  ALL: ["SELECT", "INSERT", "UPDATE", "DELETE"],
};

// Derivación de GRANTs mínimos para RLS-024, compartida por la sección
// directa y el fallback manual: si no deriva nada (ej: políticas solo de
// service_role, que no es un rol de app), devuelve null y el hallazgo
// baja a revisión manual en vez de perderse en silencio.
function grantDerivation(snap, table) {
  const ps = policiesFor(snap, table);
  const roles = [
    ...new Set(
      ps
        .flatMap((p) => p.roles ?? [])
        .filter((r) => norm(r) !== "service_role")
        .map((r) => (norm(r) === "public" ? "authenticated" : r))
    ),
  ];
  const privs = [...new Set(ps.flatMap((p) => CMD_PRIVS[p.cmd] ?? []))];
  if (!ps.length || !roles.length || !privs.length) return null;
  return { roles, privs };
}

function mentionsCaller(s) {
  return /auth\.uid\(\)|auth\.jwt\(\)|auth\.role\(\)|current_user|session_user/i.test(
    s ?? ""
  );
}

/** Propuesta comentada para una política: DROP + CREATE acotado al dueño.
 *  Devuelve null si no hay columna uid (no se inventa ninguna). */
function proposedReplacement(snapshot, finding, policy) {
  const ownerCol = detectUidColumn(snapshot, policy.table);
  if (!ownerCol) return null;
  const uidExpr = `auth.uid() = ${ownerCol}`;
  // public abarca todos los roles: la propuesta lo baja a authenticated y
  // lo dice en el comentario, para que el autor lo ajuste si lee como anon.
  const roles = (policy.roles ?? []).map((r) =>
    norm(r) === "public" ? "authenticated" : r
  );
  let qual = policy.qual;
  let withCheck = policy.withCheck;
  if (finding.checkId === "RLS-002" || finding.checkId === "RLS-003") {
    qual = `(${uidExpr})`;
    if (policy.cmd === "ALL" || policy.cmd === "INSERT" || policy.cmd === "UPDATE")
      withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-025") {
    // Solo el USING, salvo ALL: en ALL el INSERT no hereda el USING (su
    // WITH CHECK omitido es true), así que el INSERT quedaría abierto si
    // no se acota explícito. En UPDATE con WITH CHECK ya presente se
    // respeta el existente; si falta, hereda el USING nuevo.
    qual = `(${uidExpr})`;
    if (policy.cmd === "ALL") withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-026") {
    // UPDATE: acotar el USING y, si el WITH CHECK falta, es true o no
    // menciona al caller, acotarlo también (si ya está acotado, se
    // respeta: el USING era el hueco). DELETE no tiene WITH CHECK:
    // no se le inventa uno (CREATE POLICY para DELETE con WITH CHECK
    // es error en Postgres). ALL: acotar ambos, igual que RLS-003.
    qual = `(${uidExpr})`;
    if (
      ["UPDATE", "ALL"].includes(policy.cmd) &&
      (!norm(withCheck) || isTrueExpr(withCheck) || !mentionsCaller(withCheck))
    )
      withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-027") {
    // Solo el WITH CHECK: el USING se deja intacto (en INSERT no aplica
    // y en UPDATE el hueco era el check, no el USING). Si el USING
    // también está abierto, ese hallazgo (RLS-002/003/025/026) propone
    // su propio reemplazo y el fix deduplica por política.
    withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-004") {
    withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-007") {
    withCheck = `(${uidExpr})`;
  } else if (finding.checkId === "RLS-008") {
    withCheck = norm(qual) && mentionsCaller(qual) ? qual : `(${uidExpr})`;
  }
  const header = [
    `-- Propuesta para ${finding.checkId} (${policy.table}, política "${policy.name}"):`,
    `-- revisa que ${ownerCol} sea de verdad la columna dueño y que los roles`,
    `-- sean los de tu app (public se propone como authenticated) antes de`,
    `-- descomentar. La política original se reemplaza, no se duplica.`,
  ];
  return [
    ...header,
    `-- ${dropPolicySql(snapshot, policy)}`,
    `-- ${createPolicySql(snapshot, policy, { roles, qual, withCheck })}`,
  ];
}

/**
 * Genera el SQL de remediación para los hallazgos dados.
 * findings: salida de runChecks (o ya filtrada por config). Los "info"
 * se excluyen; cada hallazgo accionable aparece en el archivo: como SQL
 * directo, como propuesta comentada o como revisión manual.
 */
export function renderFixSql(snapshot, findings) {
  const snap = {
    tables: snapshot.tables ?? [],
    policies: snapshot.policies ?? [],
    grants: snapshot.grants ?? [],
    functions: snapshot.functions ?? [],
    columns: snapshot.columns ?? [],
    schema: snapshot.schema ?? "public",
  };
  const actionable = (findings ?? []).filter((f) => f.severity !== "info");
  const out = [
    `-- supa-audit -- SQL de remediación generado automáticamente.`,
    `-- ¡REVÍSALO ANTES DE APLICARLO! supa-audit nunca modifica tu base:`,
    `-- este archivo es una propuesta, no una ejecución. Corre primero en`,
    `-- staging dentro de una transacción (BEGIN; ... COMMIT;) y verifica`,
    `-- que tu app sigue funcionando: un GRANT o un FORCE de más rompe`,
    `-- accesos legítimos igual que un RLS de menos los expone.`,
    `-- Hallazgos accionables en este reporte: ${actionable.length}.`,
    ``,
  ];
  if (!actionable.length) {
    out.push(`-- Sin hallazgos accionables: no hay nada que remediar.`);
    return out.join("\n") + "\n";
  }

  // ── 1. Cambios directos ────────────────────────────────────────────
  const direct = [];
  const seenTable = new Set();
  const seenPolicy = new Set();
  for (const f of actionable) {
    if (f.checkId === "RLS-001" || f.checkId === "RLS-014") {
      const t = snap.tables.find((x) => x.name === f.table);
      if (!t || seenTable.has(`rls-${f.checkId}:${f.table}`)) continue;
      seenTable.add(`rls-${f.checkId}:${f.table}`);
      if (f.checkId === "RLS-001") {
        direct.push(
          `-- ${f.checkId}: RLS deshabilitado en ${f.table}.`,
          `ALTER TABLE ${qt(schemaOf(snap, t), t.name)} ENABLE ROW LEVEL SECURITY;`
        );
      } else {
        direct.push(
          `-- ${f.checkId}: ${f.table} no fuerza RLS (el owner bypasea).`,
          `-- OJO: tras el FORCE, las conexiones como owner también pasan`,
          `-- por las políticas. Si tu backend se conecta como owner,`,
          `-- cambia su rol antes de correr esto.`,
          `ALTER TABLE ${qt(schemaOf(snap, t), t.name)} FORCE ROW LEVEL SECURITY;`
        );
      }
    } else if (f.checkId === "RLS-006") {
      if (seenTable.has(`revoke:${f.table}`)) continue;
      seenTable.add(`revoke:${f.table}`);
      const privs = [
        ...new Set(grantsFor(snap, f.table, "anon").map((g) => g.privilege)),
      ];
      if (privs.length) {
        direct.push(
          `-- ${f.checkId}: anon tiene ${privs.join(", ")} sobre ${f.table} sin RLS.`,
          `REVOKE ${privs.join(", ")} ON ${qt(snap.schema, f.table)} FROM anon;`
        );
      }
    } else if (f.checkId === "RLS-022") {
      for (const p of policiesFor(snap, f.table)) {
        if (!(p.roles ?? []).map(norm).includes("service_role")) continue;
        if (seenPolicy.has(`${p.table}:${p.name}`)) continue;
        seenPolicy.add(`${p.table}:${p.name}`);
        const rest = (p.roles ?? []).filter((r) => norm(r) !== "service_role");
        direct.push(
          `-- ${f.checkId}: la política "${p.name}" nombra a service_role,`,
          `-- que bypasea RLS: nunca se evalúa. Se reconstruye sin él.`
        );
        direct.push(dropPolicySql(snap, p));
        if (rest.length) direct.push(createPolicySql(snap, p, { roles: rest }));
      }
    } else if (f.checkId === "RLS-024") {
      if (seenTable.has(`grant:${f.table}`)) continue;
      seenTable.add(`grant:${f.table}`);
      const derived = grantDerivation(snap, f.table);
      if (derived) {
        direct.push(
          `-- ${f.checkId}: ${f.table} tiene políticas pero ningún GRANT:`,
          `-- se otorga el mínimo según los comandos de sus políticas.`,
          ...derived.roles.map(
            (r) =>
              `GRANT ${derived.privs.join(", ")} ON ${qt(snap.schema, f.table)} TO ${q(r)};`
          )
        );
      }
    }
  }
  if (direct.length) {
    out.push(`-- ── 1. Cambios directos (revisar y correr) ──`, ``, ...direct, ``);
  }

  // ── 2. Reemplazos propuestos (comentados) ──────────────────────────
  const proposed = [];
  const proposedPolicyKeys = new Set();
  const proposedFindingCovered = new Set();
  for (const f of actionable) {
    if (!PROPOSED_IDS.has(f.checkId)) continue;
    for (const p of policiesFor(snap, f.table)) {
      if (!PROPOSED_MATCH[f.checkId](p)) continue;
      const key = `${p.table}:${p.name}`;
      const replacement = proposedReplacement(snap, f, p);
      if (!replacement) continue;
      proposedFindingCovered.add(f);
      if (proposedPolicyKeys.has(key)) continue;
      proposedPolicyKeys.add(key);
      proposed.push(...replacement, ``);
    }
  }
  if (proposed.length) {
    out.push(
      `-- ── 2. Reemplazos propuestos (COMENTADOS: revisa y descomenta) ──`,
      ``,
      ...proposed
    );
  }

  // ── 3. Revisión manual ─────────────────────────────────────────────
  const manual = [];
  for (const f of actionable) {
    if (DIRECT_IDS.has(f.checkId)) {
      // Directo sin derivación posible (ej: RLS-006 sin grants en el
      // snapshot, RLS-024 solo con service_role): no se pierde, baja a
      // manual con su remedio.
      let derived = true;
      if (f.checkId === "RLS-001" || f.checkId === "RLS-014")
        derived = snap.tables.some((t) => t.name === f.table);
      else if (f.checkId === "RLS-006")
        derived = grantsFor(snap, f.table, "anon").length > 0;
      else if (f.checkId === "RLS-022")
        derived = policiesFor(snap, f.table).some((p) =>
          (p.roles ?? []).map(norm).includes("service_role")
        );
      else if (f.checkId === "RLS-024")
        derived = grantDerivation(snap, f.table) !== null;
      if (derived) continue;
    } else if (PROPOSED_IDS.has(f.checkId)) {
      if (proposedFindingCovered.has(f)) continue;
    }
    manual.push(
      `-- [${f.checkId}] ${f.title} — ${f.table ?? "sin tabla"}: ${f.detail}`,
      ...(f.fix ? [`--   Remedio sugerido: ${f.fix}`] : []),
      ``
    );
  }
  if (manual.length) {
    out.push(
      `-- ── 3. Revisión manual (sin SQL automático: decide tú) ──`,
      ``,
      ...manual
    );
  }

  out.push(`-- Fin del archivo generado por supa-audit.`);
  return out.join("\n") + "\n";
}
