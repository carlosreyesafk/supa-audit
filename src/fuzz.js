// supa-audit — fuzz cross-tenant (simulación estática, sin tocar datos).
//
// Modela lo que Postgres decidiría si un tenant atacante (B) intenta leer o
// escribir filas de otro tenant (A), a partir del snapshot de introspect().
// Es una SIMULACIÓN sobre las expresiones de las políticas, no consultas en
// vivo: no crea usuarios, no inserta filas y no necesita credenciales.
// Los casos que no se pueden decidir estáticamente salen como UNKNOWN con
// la razón, para que el fuzz en vivo (o pgTAP) los confirme.
//
// Veredictos por intento (tabla × operación):
//   LEAK    — el atacante pasa: USING/WITH CHECK (true), sin USING, o un
//             filtro que no ata al dueño de la fila (ej. solo rol JWT).
//   BLOCKED — el atacante no pasa: RLS sin políticas, o política que ata la
//             fila al caller (auth.uid() = <columna dueño>), o falta el grant.
//   UNKNOWN — no decidible estáticamente (ej. tenant_id = 5: depende de
//             quién sea el atacante; políticas RESTRICTIVE mezcladas).

const OWNER_COLUMNS = [
  "user_id",
  "owner_id",
  "tenant_id",
  "author_id",
  "created_by",
  "profile_id",
  "account_id",
  "customer_id",
];

const OPS = ["SELECT", "INSERT", "UPDATE", "DELETE"];

const norm = (s) => (s ?? "").toString().trim().toLowerCase();
const isTrueExpr = (s) => norm(s) === "true";
const mentionsCaller = (s) =>
  /auth\.uid\(\)|auth\.jwt\(\)|auth\.role\(\)|current_user|session_user/i.test(s ?? "");
// auth.uid() = <columna>  (o al revés): ata la fila al usuario actual.
const bindsOwner = (s) =>
  /auth\.uid\(\)\s*=\s*[\w."]+|[\w."]+\s*=\s*auth\.uid\(\)/i.test(s ?? "");

/** Columna dueño de una tabla: de columns, o inferida de sus políticas. */
export function detectOwnerColumn(snapshot, tableName) {
  const cols = (snapshot.columns ?? []).filter((c) => c.table === tableName);
  for (const cand of OWNER_COLUMNS) {
    if (cols.some((c) => norm(c.column ?? c.name) === cand)) return cand;
  }
  // Sin metadata de columnas: inferir de las expresiones de la tabla.
  const exprs = (snapshot.policies ?? [])
    .filter((p) => p.table === tableName)
    .flatMap((p) => [p.qual, p.withCheck]);
  for (const cand of OWNER_COLUMNS) {
    if (exprs.some((e) => new RegExp(`\\b${cand}\\b`, "i").test(e ?? "")))
      return cand;
  }
  return null;
}

function policiesFor(snapshot, table, cmd) {
  return (snapshot.policies ?? []).filter(
    (p) =>
      p.table === table && (p.cmd === cmd || p.cmd === "ALL")
  );
}

function hasGrant(snapshot, table, op) {
  return (snapshot.grants ?? []).some(
    (g) =>
      g.table === table &&
      ["anon", "authenticated"].includes(g.grantee) &&
      norm(g.privilege) === norm(op)
  );
}

/** Clasifica UNA expresión de política para el intento atacante-vs-víctima. */
function classifyExpr(expr, op) {
  if (expr === null || expr === undefined || norm(expr) === "") {
    // Sin USING (SELECT/UPDATE/DELETE) o sin WITH CHECK (INSERT): Postgres
    // lo trata como "true" para ese comando.
    return {
      verdict: "LEAK",
      reason: `sin ${op === "INSERT" ? "WITH CHECK" : "USING"}: Postgres lo evalúa como verdadero`,
    };
  }
  if (isTrueExpr(expr))
    return { verdict: "LEAK", reason: `expresión literalmente "true"` };
  if (bindsOwner(expr))
    return {
      verdict: "BLOCKED",
      reason: `ata la fila al caller (${expr.trim()})`,
    };
  if (mentionsCaller(expr))
    return {
      verdict: "LEAK",
      reason: `menciona al caller pero no ata al dueño de la fila (${expr.trim()}) — cualquier usuario autenticado pasa`,
    };
  return {
    verdict: "UNKNOWN",
    reason: `expresión no decidible estáticamente (${expr.trim()})`,
  };
}

/** Evalúa un intento: tabla × operación, atacante B contra fila de víctima A. */
export function fuzzAttempt(snapshot, table, op) {
  const t = (snapshot.tables ?? []).find((x) => x.name === table);
  if (!t)
    return { table, op, verdict: "UNKNOWN", reason: "tabla no encontrada en el snapshot" };
  if (!t.rlsEnabled)
    return {
      table,
      op,
      verdict: "LEAK",
      reason: "RLS deshabilitado: no hay ninguna barrera",
      policy: null,
    };
  const all = policiesFor(snapshot, table, op);
  if (!all.length)
    return {
      table,
      op,
      verdict: "BLOCKED",
      reason: "RLS activo y cero políticas para esta operación: Postgres niega todo",
      policy: null,
    };
  const permissive = all.filter((p) => norm(p.permissive) === "permissive");
  const restrictive = all.filter((p) => norm(p.permissive) === "restrictive");
  if (!permissive.length)
    return {
      table,
      op,
      verdict: "BLOCKED",
      reason: "solo políticas restrictivas: sin una permisiva que pase, no hay acceso",
      policy: null,
    };
  // Postgres: basta UNA permisiva que pase (OR) + TODAS las restrictivas.
  // Con restrictivas presentes, el resultado depende de ellas: no decidible.
  // UPDATE evalúa USING (fila existente) y WITH CHECK (fila nueva): si
  // cualquiera deja pasar al atacante, la fila puede leerse o "escapar".
  const evaluated = permissive.map((p) => {
    if (op === "UPDATE") {
      const using = classifyExpr(p.qual, op);
      // Sin WITH CHECK, Postgres hereda el USING (no "true" como en INSERT).
      const check = classifyExpr(p.withCheck ?? p.qual, op);
      if (using.verdict === "LEAK" || check.verdict === "LEAK") {
        const bad = using.verdict === "LEAK" ? "USING" : "WITH CHECK";
        const why = using.verdict === "LEAK" ? using.reason : check.reason;
        return { policy: p.name, verdict: "LEAK", reason: `${bad} deja pasar: ${why}` };
      }
      if (using.verdict === "UNKNOWN" || check.verdict === "UNKNOWN")
        return { policy: p.name, verdict: "UNKNOWN", reason: `USING o WITH CHECK no decidible (${using.reason} / ${check.reason})` };
      return { policy: p.name, verdict: "BLOCKED", reason: "USING y WITH CHECK atan al caller" };
    }
    return {
      policy: p.name,
      ...classifyExpr(op === "INSERT" ? p.withCheck : p.qual, op),
    };
  });
  if (evaluated.some((e) => e.verdict === "LEAK")) {
    const leak = evaluated.find((e) => e.verdict === "LEAK");
    return {
      table,
      op,
      verdict: "LEAK",
      reason: `la política "${leak.policy}" deja pasar al atacante: ${leak.reason}`,
      policy: leak.policy,
      ...(restrictive.length
        ? { note: `${restrictive.length} política(s) restrictiva(s) presente(s): confirmar en vivo` }
        : {}),
    };
  }
  if (evaluated.some((e) => e.verdict === "UNKNOWN")) {
    const unk = evaluated.find((e) => e.verdict === "UNKNOWN");
    return {
      table,
      op,
      verdict: "UNKNOWN",
      reason: `la política "${unk.policy}" no se puede decidir sin datos reales: ${unk.reason}`,
      policy: unk.policy,
    };
  }
  return {
    table,
    op,
    verdict: "BLOCKED",
    reason: `todas las políticas permisivas atan al caller (${evaluated.map((e) => `"${e.policy}"`).join(", ")})`,
    policy: evaluated.map((e) => e.policy).join(", "),
  };
}

/**
 * Corre el fuzz completo sobre el snapshot. Devuelve intentos + resumen.
 * El gate de grants se reporta aparte (grantGate) sin ocultar el veredicto
 * de la política: si no hay grant, el atacante tampoco llega, pero la
 * política seguiría siendo el problema si el grant se otorga mañana.
 */
export function runFuzz(snapshot) {
  const attempts = [];
  for (const t of snapshot.tables ?? []) {
    const ownerColumn = detectOwnerColumn(snapshot, t.name);
    for (const op of OPS) {
      const r = fuzzAttempt(snapshot, t.name, op);
      attempts.push({
        ...r,
        ownerColumn,
        grantGate: hasGrant(snapshot, t.name, op)
          ? "granted"
          : "no-grant (el atacante no tiene permiso: doble barrera)",
      });
    }
  }
  const summary = {
    tables: (snapshot.tables ?? []).length,
    attempts: attempts.length,
    leaks: attempts.filter((a) => a.verdict === "LEAK").length,
    blocked: attempts.filter((a) => a.verdict === "BLOCKED").length,
    unknown: attempts.filter((a) => a.verdict === "UNKNOWN").length,
  };
  return { attempts, summary };
}

export { OPS, OWNER_COLUMNS };
