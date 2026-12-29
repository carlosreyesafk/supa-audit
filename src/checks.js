// supa-audit — catálogo de 27 checks de seguridad RLS.
// Funciones puras sobre el snapshot de introspect(): fáciles de testear,
// sin efectos secundarios. Cada check devuelve findings con severidad,
// explicación y remedio accionable.

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const norm = (s) => (s ?? "").toString().trim().toLowerCase();
const isTrueExpr = (s) => norm(s) === "true";
const mentionsCaller = (s) =>
  /auth\.uid\(\)|auth\.jwt\(\)|auth\.role\(\)|current_user|session_user/i.test(s ?? "");

function policiesFor(snapshot, table, cmd) {
  return snapshot.policies.filter(
    (p) =>
      p.table === table &&
      (cmd === undefined || p.cmd === cmd || p.cmd === "ALL")
  );
}

function permissiveFor(snapshot, table, cmd) {
  return policiesFor(snapshot, table, cmd).filter(
    (p) => norm(p.permissive) === "permissive"
  );
}

const CHECKS = [
  // ── CRITICAL ──────────────────────────────────────────────────────────
  {
    id: "RLS-001",
    severity: "critical",
    title: "RLS deshabilitado en tabla",
    run(snap) {
      return snap.tables
        .filter((t) => !t.rlsEnabled)
        .map((t) => ({
          table: t.name,
          detail: `La tabla "${t.name}" no tiene Row Level Security. Cualquier rol con GRANT lee y escribe todas las filas.`,
          fix: `ALTER TABLE ${t.name} ENABLE ROW LEVEL SECURITY; y crea políticas por rol/operación.`,
        }));
    },
  },
  {
    id: "RLS-002",
    severity: "critical",
    title: "Política permisiva con USING (true) en lectura",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["SELECT", "ALL"].includes(p.cmd) &&
            isTrueExpr(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" permite SELECT a todos los roles (${(p.roles ?? []).join(", ") || "?"}) sin filtrar por usuario.`,
          fix: `Restringe el USING a filas del caller, ej: USING (auth.uid() = user_id).`,
        }));
    },
  },
  {
    id: "RLS-003",
    severity: "critical",
    title: "Política permisiva con USING (true) en ALL",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            p.cmd === "ALL" &&
            isTrueExpr(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" abre TODAS las operaciones (SELECT/INSERT/UPDATE/DELETE) sin restricción.`,
          fix: `Separa la política por comando y acota cada USING/WITH CHECK al caller.`,
        }));
    },
  },

  // ── HIGH ──────────────────────────────────────────────────────────────
  {
    id: "RLS-025",
    severity: "critical",
    title: "Política permisiva sin USING: Postgres la evalúa como verdadera",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["SELECT", "UPDATE", "DELETE", "ALL"].includes(p.cmd) &&
            !norm(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" (${p.cmd}) no define USING: en Postgres un USING omitido se evalúa como verdadero, así que cualquier rol nombrado (${(p.roles ?? []).join(", ") || "?"}) pasa sin filtrar por usuario. Es el mismo hueco que USING (true), pero invisible en una revisión rápida: el fuzz ya lo trataba como fuga y el catálogo lo dejaba pasar en silencio.`,
          fix: `Agrega un USING acotado al caller, ej: USING (auth.uid() = user_id), o documenta que la tabla es deliberadamente abierta.`,
        }));
    },
  },
  {
    id: "RLS-026",
    severity: "critical",
    title: "Política permisiva con USING (true) en escritura",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["UPDATE", "DELETE", "ALL"].includes(p.cmd) &&
            isTrueExpr(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail:
            p.cmd === "DELETE"
              ? `La política "${p.name}" (DELETE) permite borrar cualquier fila: DELETE no tiene WITH CHECK que la frene, así que un USING (true) es borrado total para cualquier rol nombrado (${(p.roles ?? []).join(", ") || "?"}).`
              : `La política "${p.name}" (${p.cmd}) permite modificar cualquier fila: el USING (true) deja pasar la fila vieja y el WITH CHECK solo acota la versión nueva, así que un atacante puede reescribir campos de filas ajenas mientras no toque la columna dueño. RLS-002/003 solo miraban SELECT y ALL: este hueco en UPDATE/DELETE pasaba en silencio.`,
          fix: `Acota el USING al caller, ej: USING (auth.uid() = user_id), y en UPDATE acota también el WITH CHECK a la misma condición.`,
        }));
    },
  },
  {
    id: "RLS-004",
    severity: "high",
    title: "WITH CHECK (true) en escritura",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["INSERT", "UPDATE", "ALL"].includes(p.cmd) &&
            isTrueExpr(p.withCheck)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" (${p.cmd}) permite escribir cualquier fila sin validar el dueño.`,
          fix: `Acota el WITH CHECK, ej: WITH CHECK (auth.uid() = user_id).`,
        }));
    },
  },
  {
    id: "RLS-005",
    severity: "high",
    title: "RLS activo pero sin políticas",
    run(snap) {
      return snap.tables
        .filter(
          (t) =>
            t.rlsEnabled &&
            !snap.policies.some((p) => p.table === t.name)
        )
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" tiene RLS pero cero políticas: Postgres niega TODO el acceso (tu app también se rompe).`,
          fix: `Crea las políticas que tu app necesita o desactiva RLS si la tabla es interna.`,
        }));
    },
  },
  {
    id: "RLS-006",
    severity: "high",
    title: "Rol anon con grants y sin RLS",
    run(snap) {
      const out = [];
      for (const t of snap.tables.filter((t) => !t.rlsEnabled)) {
        const privs = [
          ...new Set(
            snap.grants
              .filter((g) => g.table === t.name && g.grantee === "anon")
              .map((g) => g.privilege)
          ),
        ];
        if (privs.length)
          out.push({
            table: t.name,
            detail: `El rol anon (público, sin login) tiene ${privs.join(", ")} sobre "${t.name}" y no hay RLS que lo frene.`,
            fix: `Revoca con REVOKE ${privs.join(", ")} ON ${t.name} FROM anon; o habilita RLS con políticas.`,
          });
      }
      return out;
    },
  },
  {
    id: "RLS-007",
    severity: "high",
    title: "INSERT sin WITH CHECK",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["INSERT", "ALL"].includes(p.cmd) &&
            !norm(p.withCheck) &&
            !isTrueExpr(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" permite INSERT pero no define WITH CHECK: el usuario puede crear filas que no debería ver ni poseer.`,
          fix: `Agrega WITH CHECK (auth.uid() = user_id) a la política de INSERT.`,
        }));
    },
  },
  {
    id: "RLS-008",
    severity: "high",
    title: "UPDATE sin WITH CHECK",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["UPDATE", "ALL"].includes(p.cmd) &&
            !norm(p.withCheck)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" permite UPDATE sin WITH CHECK: una fila puede "escapar" del scope del usuario tras modificarla.`,
          fix: `Agrega WITH CHECK con la misma condición del USING.`,
        }));
    },
  },
  {
    id: "RLS-009",
    severity: "high",
    title: "Política que no referencia al caller",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            norm(p.qual) &&
            !isTrueExpr(p.qual) &&
            !mentionsCaller(p.qual)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" filtra por "${p.qual}" pero nunca menciona al usuario actual (auth.uid(), auth.jwt(), current_user…). Probablemente es más amplia de lo que crees.`,
          fix: `Verifica que el filtro realmente acote por tenant/usuario; si no, agrega la condición del caller.`,
        }));
    },
  },

  {
    id: "RLS-027",
    severity: "high",
    title: "WITH CHECK que no referencia al caller en escritura",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["INSERT", "UPDATE", "ALL"].includes(p.cmd) &&
            norm(p.withCheck) &&
            !isTrueExpr(p.withCheck) &&
            !mentionsCaller(p.withCheck)
        )
        .map((p) => ({
          table: p.table,
          detail:
            p.cmd === "INSERT"
              ? `La política "${p.name}" (INSERT) valida la fila nueva con "${p.withCheck}" sin mencionar al caller: cualquier usuario puede crear filas a nombre de otro dueño o de otro tenant mientras cumpla esa condición genérica. RLS-009 solo miraba el USING, y en INSERT el USING ni siquiera aplica: el WITH CHECK era la única barrera y no ata al usuario.`
              : `La política "${p.name}" (${p.cmd}) valida la fila nueva con "${p.withCheck}" sin mencionar al caller: aunque el USING acote la fila vieja, un usuario puede reescribir la columna dueño/tenant y la fila "escapa" de su scope tras el UPDATE. Sin WITH CHECK el caso lo cubren RLS-007/008 y con WITH CHECK (true) lo cubre RLS-004; este es el intermedio que pasaba en silencio.`,
          fix: `Acota el WITH CHECK al caller, ej: WITH CHECK (auth.uid() = user_id), con la misma condición de ownership del USING.`,
        }));
    },
  },
  {
    id: "RLS-021",
    severity: "high",
    title: "Solo políticas restrictivas: nadie pasa",
    run(snap) {
      return snap.tables
        .filter((t) => {
          const ps = policiesFor(snap, t.name);
          return (
            t.rlsEnabled &&
            ps.length > 0 &&
            ps.every((p) => norm(p.permissive) === "restrictive")
          );
        })
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" solo tiene políticas RESTRICTIVE: en Postgres las restrictivas se combinan con AND sobre el resultado de las permisivas, y sin ninguna permisiva el resultado es denegar siempre. Ni siquiera los dueños leen sus filas.`,
          fix: `Agrega al menos una política PERMISSIVE acotada por comando; las restrictivas solo recortan sobre ella, no abren acceso por sí solas.`,
        }));
    },
  },

  // ── MEDIUM ────────────────────────────────────────────────────────────
  {
    id: "RLS-010",
    severity: "medium",
    title: "Política aplicada al rol public",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            (p.roles ?? []).map(norm).includes("public")
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" aplica al rol "public" (todos los roles de la base, sin excepción).`,
          fix: `Limita roles a anon/authenticated según el caso, o elimina la política si era un default.`,
        }));
    },
  },
  {
    id: "RLS-011",
    severity: "medium",
    title: "Sin política de DELETE",
    run(snap) {
      return snap.tables
        .filter((t) => {
          const cmds = new Set(
            policiesFor(snap, t.name).map((p) => p.cmd)
          );
          return (
            t.rlsEnabled &&
            cmds.size > 0 &&
            !cmds.has("DELETE") &&
            !cmds.has("ALL")
          );
        })
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" permite leer/crear/editar pero nadie puede borrar filas (ni siquiera sus dueños). Trampa de usabilidad y de retención de datos.`,
          fix: `Agrega una política de DELETE acotada al dueño, o documenta que el borrado es intencionalmente imposible.`,
        }));
    },
  },
  {
    id: "RLS-012",
    severity: "medium",
    title: "Múltiples políticas permisivas se suman (OR)",
    run(snap) {
      const out = [];
      for (const t of snap.tables) {
        for (const cmd of ["SELECT", "INSERT", "UPDATE", "DELETE"]) {
          const ps = permissiveFor(snap, t.name, cmd).filter(
            (p) => p.cmd === cmd
          );
          if (ps.length > 1)
            out.push({
              table: t.name,
              detail: `"${t.name}" tiene ${ps.length} políticas permisivas en ${cmd} (${ps.map((p) => `"${p.name}"`).join(", ")}): en Postgres se combinan con OR — el acceso real es la UNIÓN de todas.`,
              fix: `Consolida en una sola política por comando o audita que la unión sea la deseada.`,
            });
        }
      }
      return out;
    },
  },
  {
    id: "RLS-013",
    severity: "medium",
    title: "Grant a un rol sin política que lo cubra",
    run(snap) {
      const out = [];
      for (const t of snap.tables.filter((t) => t.rlsEnabled)) {
        const granted = [
          ...new Set(
            snap.grants
              .filter(
                (g) =>
                  g.table === t.name &&
                  ["anon", "authenticated"].includes(g.grantee)
              )
              .map((g) => g.grantee)
          ),
        ];
        const covered = new Set();
        for (const p of policiesFor(snap, t.name))
          for (const r of p.roles ?? []) covered.add(norm(r));
        const uncovered = granted.filter(
          (r) => !covered.has(r) && !covered.has("public")
        );
        if (uncovered.length)
          out.push({
            table: t.name,
            detail: `"${t.name}" otorga acceso a ${uncovered.join(", ")} pero ninguna política los nombra: con RLS activo esas filas quedan invisibles (o el grant es ruido).`,
            fix: `Alinea grants y políticas: nombra el rol en la política o revoca el grant sobrante.`,
          });
      }
      return out;
    },
  },
  {
    id: "RLS-023",
    severity: "medium",
    title: "Sin política de SELECT",
    run(snap) {
      return snap.tables
        .filter((t) => {
          const cmds = new Set(policiesFor(snap, t.name).map((p) => p.cmd));
          return (
            t.rlsEnabled &&
            cmds.size > 0 &&
            !cmds.has("SELECT") &&
            !cmds.has("ALL")
          );
        })
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" tiene políticas pero ninguna de SELECT: con RLS activo nadie puede leer la tabla (ni siquiera sus dueños). Es el espejo de RLS-011 para lectura.`,
          fix: `Agrega una política de SELECT acotada al dueño/tenant, o documenta que la tabla es solo de escritura.`,
        }));
    },
  },
  {
    id: "RLS-024",
    severity: "medium",
    title: "Políticas sin grants: nadie llega a la tabla",
    run(snap) {
      return snap.tables
        .filter(
          (t) =>
            t.rlsEnabled &&
            policiesFor(snap, t.name).length > 0 &&
            !snap.grants.some((g) => g.table === t.name)
        )
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" tiene políticas pero ningún GRANT a anon/authenticated/public/service_role: PostgREST y la API nunca llegan a evaluar esas políticas porque ningún rol de app tiene permiso sobre la tabla.`,
          fix: `Otorga el GRANT mínimo al rol que usa tu app (ej: GRANT SELECT ON ${t.name} TO authenticated;) o elimina las políticas si la tabla es interna.`,
        }));
    },
  },
  {
    id: "RLS-014",
    severity: "medium",
    title: "RLS no forzado: el owner bypasea las políticas",
    run(snap) {
      return snap.tables
        .filter((t) => t.rlsEnabled && !t.rlsForced)
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" tiene RLS pero no FORCE: el owner (${t.owner}) y superusuarios ven todo sin pasar por las políticas. Si tu backend se conecta como owner, RLS no te protege.`,
          fix: `Conéctate con un rol sin bypass, o usa ALTER TABLE ${t.name} FORCE ROW LEVEL SECURITY; si aplica.`,
        }));
    },
  },
  {
    id: "RLS-015",
    severity: "medium",
    title: "Función SECURITY DEFINER sin search_path",
    run(snap) {
      return snap.functions
        .filter((f) => !f.hasSearchPath)
        .map((f) => ({
          table: null,
          detail: `La función "${f.name}" es SECURITY DEFINER (corre como ${f.owner}) sin search_path fijo: un atacante puede secuestrar la resolución de objetos (search_path hijacking).`,
          fix: `ALTER FUNCTION ${f.name}(...) SET search_path = public, pg_temp;`,
        }));
    },
  },
  {
    id: "RLS-016",
    severity: "medium",
    title: "Comparación frágil del rol en el JWT",
    run(snap) {
      return snap.policies
        .filter((p) =>
          /auth\.jwt\(\)\s*->>?\s*['"]role['"]/i.test(p.qual ?? "")
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" compara el rol parseando el JWT a mano (auth.jwt() ->> 'role'). Frágil ante cambios de claims.`,
          fix: `Usa auth.role() en vez de parsear el JWT manualmente.`,
        }));
    },
  },

  // ── LOW ───────────────────────────────────────────────────────────────
  {
    id: "RLS-017",
    severity: "low",
    title: "Tabla sin primary key",
    run(snap) {
      return snap.tables
        .filter((t) => !t.hasPk)
        .map((t) => ({
          table: t.name,
          detail: `"${t.name}" no tiene primary key: rompe upserts de PostgREST, Realtime y dificulta identificar filas en auditorías.`,
          fix: `Agrega una PK (idealmente uuid/bigint generated).`,
        }));
    },
  },
  {
    id: "RLS-018",
    severity: "low",
    title: "Nombre de política sugiere template por defecto",
    run(snap) {
      return snap.policies
        .filter((p) =>
          /enable\s+(read|insert|update|delete|all)\s+access\s+for\s+(all\s+users|everyone|authenticated\s+users)/i.test(
            p.name ?? ""
          )
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" usa el nombre del template por defecto de Supabase ("Enable … for all users"): casi siempre significa acceso más amplio del necesario y que nadie la revisó.`,
          fix: `Reemplázala por una política nombrada y acotada a tu modelo de datos.`,
        }));
    },
  },
  {
    id: "RLS-019",
    severity: "low",
    title: "USING y WITH CHECK inconsistentes en UPDATE",
    run(snap) {
      return snap.policies
        .filter(
          (p) =>
            norm(p.permissive) === "permissive" &&
            ["UPDATE", "ALL"].includes(p.cmd) &&
            norm(p.qual) &&
            norm(p.withCheck) &&
            mentionsCaller(p.qual) !== mentionsCaller(p.withCheck)
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" menciona al caller en el USING pero no en el WITH CHECK (o viceversa): el scope de lectura y el de escritura no coinciden.`,
          fix: `Usa la misma condición de ownership en USING y WITH CHECK.`,
        }));
    },
  },

  {
    id: "RLS-022",
    severity: "low",
    title: "Política para service_role: nunca aplica",
    run(snap) {
      return snap.policies
        .filter((p) => (p.roles ?? []).map(norm).includes("service_role"))
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" nombra a service_role, pero ese rol bypasea RLS por diseño: la política nunca se evalúa para él. Si la intención era restringir la clave de servicio, no lo está haciendo.`,
          fix: `Quita service_role de la política (código muerto que confunde) y controla su acceso con GRANTs y con la clave en el backend, no con RLS.`,
        }));
    },
  },

  // ── INFO (refuerzo positivo) ───────────────────────────────────────────
  {
    id: "RLS-020",
    severity: "info",
    title: "Política bien acotada al dueño (auth.uid())",
    run(snap) {
      return snap.policies
        .filter((p) =>
          /auth\.uid\(\)\s*=\s*[\w."]*user_id/i.test(p.qual ?? "")
        )
        .map((p) => ({
          table: p.table,
          detail: `La política "${p.name}" acota correctamente por auth.uid() = user_id. Patrón correcto.`,
          fix: null,
        }));
    },
  },
];

/** Corre los checks dados (default: el catálogo completo) sobre un snapshot.
 *  Devuelve findings ordenados por severidad. */
export function runChecks(snapshot, checks = CHECKS) {
  const snap = {
    tables: snapshot.tables ?? [],
    policies: snapshot.policies ?? [],
    grants: snapshot.grants ?? [],
    functions: snapshot.functions ?? [],
  };
  const findings = [];
  for (const check of checks) {
    let rows;
    try {
      rows = check.run(snap) ?? [];
    } catch (err) {
      rows = [
        {
          table: null,
          detail: `El check falló: ${err.message}`,
          fix: null,
          _error: true,
        },
      ];
    }
    for (const r of rows)
      findings.push({
        checkId: check.id,
        severity: check.severity,
        title: check.title,
        table: r.table ?? null,
        detail: r.detail,
        fix: r.fix ?? null,
      });
  }
  return findings.sort(
    (a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]
  );
}

export { CHECKS, SEV_ORDER };
