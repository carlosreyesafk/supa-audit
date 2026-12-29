// Tests de --fix-out — node:test, sin dependencias.
// El generador de remediación es la parte del producto donde un error
// cuesta datos: un SQL inventado o un hallazgo perdido en silencio es
// peor que no generar nada. Por eso se afirma el SQL exacto, no solo
// que "el archivo existe": qué es ejecutable, qué queda comentado y
// qué hallazgo aparece en cada sección.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { renderFixSql, detectUidColumn } from "../src/fix.js";
import { runChecks } from "../src/checks.js";

const run = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "src", "cli.js");
const fixture = join(root, "tests", "fixtures", "vulnerable.json");

// Snapshot sintético mínimo: una tabla sin RLS con grants anon, una
// política solo-service_role, una mixta, y una tabla sin grants.
const snap = {
  schema: "public",
  tables: [
    { name: "abierta", rlsEnabled: false, rlsForced: false, hasPk: true, owner: "postgres" },
    { name: "solo_servicio", rlsEnabled: true, rlsForced: false, hasPk: true, owner: "postgres" },
    { name: "mixta", rlsEnabled: true, rlsForced: false, hasPk: true, owner: "postgres" },
    { name: "sin_grants", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" },
  ],
  policies: [
    { table: "solo_servicio", name: "p servicio", cmd: "SELECT", permissive: "PERMISSIVE", qual: "(auth.uid() = user_id)", withCheck: null, roles: ["service_role"] },
    { table: "mixta", name: "p mixta", cmd: "SELECT", permissive: "PERMISSIVE", qual: "(auth.uid() = user_id)", withCheck: null, roles: ["authenticated", "service_role"] },
    { table: "sin_grants", name: "dueños leen", cmd: "SELECT", permissive: "PERMISSIVE", qual: "(auth.uid() = user_id)", withCheck: null, roles: ["authenticated"] },
  ],
  grants: [
    { table: "abierta", grantee: "anon", privilege: "SELECT" },
    { table: "abierta", grantee: "anon", privilege: "INSERT" },
  ],
  functions: [],
  columns: [{ table: "solo_servicio", column: "user_id" }],
};

test("fix: ENABLE + REVOKE directos con schema calificado y entrecomillado", () => {
  const sql = renderFixSql(snap, runChecks(snap));
  assert.match(sql, /ALTER TABLE "public"\."abierta" ENABLE ROW LEVEL SECURITY;/);
  assert.match(sql, /REVOKE SELECT, INSERT ON "public"\."abierta" FROM anon;/);
  // El header advierte que esto es propuesta, no ejecución.
  assert.match(sql, /REVÍSALO ANTES DE APLICARLO/);
  assert.match(sql, /nunca modifica tu base/);
});

test("fix: RLS-022 reconstruye sin service_role; solo-service_role solo hace DROP", () => {
  const sql = renderFixSql(snap, runChecks(snap));
  assert.match(sql, /DROP POLICY IF EXISTS "p servicio" ON "public"\."solo_servicio";/);
  // Sin roles restantes no hay CREATE que inventar para p servicio.
  assert.doesNotMatch(sql, /CREATE POLICY "p servicio"/);
  assert.match(sql, /DROP POLICY IF EXISTS "p mixta" ON "public"\."mixta";/);
  assert.match(
    sql,
    /CREATE POLICY "p mixta" ON "public"\."mixta" FOR SELECT TO "authenticated" USING \(auth\.uid\(\) = user_id\);/
  );
});

test("fix: RLS-024 otorga el mínimo según los comandos de las políticas", () => {
  const sql = renderFixSql(snap, runChecks(snap));
  assert.match(
    sql,
    /GRANT SELECT ON "public"\."sin_grants" TO "authenticated";/
  );
});

test("fix: propuesta USING(true) comentada y acotada a la columna dueño", () => {
  const s2 = {
    schema: "public",
    tables: [{ name: "posts", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "posts", name: "lectura abierta", cmd: "SELECT", permissive: "PERMISSIVE", qual: "true", withCheck: null, roles: ["public"] },
    ],
    grants: [{ table: "posts", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "posts", column: "user_id" }],
  };
  const sql = renderFixSql(s2, runChecks(s2));
  // Comentada: descomentarla sin revisar sería cambiar el acceso en vivo.
  assert.match(sql, /-- DROP POLICY IF EXISTS "lectura abierta"/);
  assert.match(
    sql,
    /-- CREATE POLICY "lectura abierta" ON "public"\."posts" FOR SELECT TO "authenticated" USING \(auth\.uid\(\) = user_id\);/
  );
  // Ninguna línea ejecutable (sin prefijo --) crea esa política.
  const live = sql.split("\n").filter((l) => !l.startsWith("--") && l.includes("lectura abierta"));
  assert.equal(live.length, 0);
});

test("fix: RLS-025 sin USING propone DROP + CREATE acotado (ALL acota también el WITH CHECK)", () => {
  const s25 = {
    schema: "public",
    tables: [{ name: "docs", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "docs", name: "lectura sin using", cmd: "SELECT", permissive: "PERMISSIVE", qual: null, withCheck: null, roles: ["authenticated"] },
      { table: "docs", name: "todo sin using", cmd: "ALL", permissive: "PERMISSIVE", qual: null, withCheck: null, roles: ["authenticated"] },
    ],
    grants: [{ table: "docs", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "docs", column: "user_id" }],
  };
  const sql = renderFixSql(s25, runChecks(s25));
  assert.match(sql, /-- DROP POLICY IF EXISTS "lectura sin using"/);
  assert.match(
    sql,
    /-- CREATE POLICY "lectura sin using" ON "public"\."docs" FOR SELECT TO "authenticated" USING \(auth\.uid\(\) = user_id\);/
  );
  // ALL: sin WITH CHECK explícito el INSERT quedaría abierto, así que la
  // propuesta acota ambos.
  assert.match(
    sql,
    /-- CREATE POLICY "todo sin using" ON "public"\."docs" FOR ALL TO "authenticated" USING \(auth\.uid\(\) = user_id\) WITH CHECK \(auth\.uid\(\) = user_id\);/
  );
  const live = sql.split("\n").filter((l) => !l.startsWith("--") && l.includes("sin using"));
  assert.equal(live.length, 0);
});

test("fix: RLS-026 USING (true) en escritura propone acotado (UPDATE con WITH CHECK, DELETE sin él)", () => {
  const s26 = {
    schema: "public",
    tables: [{ name: "docs", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "docs", name: "upd abierto", cmd: "UPDATE", permissive: "PERMISSIVE", qual: "true", withCheck: null, roles: ["authenticated"] },
      { table: "docs", name: "del abierto", cmd: "DELETE", permissive: "PERMISSIVE", qual: "true", withCheck: null, roles: ["authenticated"] },
    ],
    grants: [{ table: "docs", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "docs", column: "user_id" }],
  };
  const sql = renderFixSql(s26, runChecks(s26));
  // UPDATE: USING y WITH CHECK acotados (sin WITH CHECK, heredar el
  // USING bastaría, pero explícito es más claro y no deja dudas).
  assert.match(
    sql,
    /-- CREATE POLICY "upd abierto" ON "public"\."docs" FOR UPDATE TO "authenticated" USING \(auth\.uid\(\) = user_id\) WITH CHECK \(auth\.uid\(\) = user_id\);/
  );
  // DELETE: solo USING — un WITH CHECK en DELETE es error en Postgres.
  assert.match(
    sql,
    /-- CREATE POLICY "del abierto" ON "public"\."docs" FOR DELETE TO "authenticated" USING \(auth\.uid\(\) = user_id\);/
  );
  assert.doesNotMatch(sql, /FOR DELETE[^;]*WITH CHECK/);
  const live = sql.split("\n").filter((l) => !l.startsWith("--") && l.includes("abierto"));
  assert.equal(live.length, 0);
});

test("fix: RLS-027 WITH CHECK sin caller propone acotado y respeta el USING", () => {
  const s27 = {
    schema: "public",
    tables: [{ name: "docs", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "docs", name: "ins genérico", cmd: "INSERT", permissive: "PERMISSIVE", qual: null, withCheck: "(status = 'draft')", roles: ["authenticated"] },
      { table: "docs", name: "upd escapa", cmd: "UPDATE", permissive: "PERMISSIVE", qual: "(auth.uid() = user_id)", withCheck: "(tenant_id IS NOT NULL)", roles: ["authenticated"] },
    ],
    grants: [{ table: "docs", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "docs", column: "user_id" }],
  };
  const sql = renderFixSql(s27, runChecks(s27));
  assert.match(
    sql,
    /-- CREATE POLICY "ins genérico" ON "public"\."docs" FOR INSERT TO "authenticated" WITH CHECK \(auth\.uid\(\) = user_id\);/
  );
  // UPDATE: el USING acotado se conserva tal cual, solo cambia el check.
  assert.match(
    sql,
    /-- CREATE POLICY "upd escapa" ON "public"\."docs" FOR UPDATE TO "authenticated" USING \(auth\.uid\(\) = user_id\) WITH CHECK \(auth\.uid\(\) = user_id\);/
  );
  const live = sql.split("\n").filter((l) => !l.startsWith("--") && (l.includes("genérico") || l.includes("escapa")));
  assert.equal(live.length, 0);
});

test("fix: RLS-025 sin columna uid baja a revisión manual", () => {
  const s25b = {
    schema: "public",
    tables: [{ name: "cosas", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "cosas", name: "abierta sin using", cmd: "SELECT", permissive: "PERMISSIVE", qual: null, withCheck: null, roles: ["authenticated"] },
    ],
    grants: [{ table: "cosas", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "cosas", column: "id" }],
  };
  const sql = renderFixSql(s25b, runChecks(s25b));
  assert.doesNotMatch(sql, /DROP POLICY IF EXISTS "abierta sin using"/);
  assert.doesNotMatch(sql, /CREATE POLICY "abierta sin using"/);
  assert.match(sql, /\[RLS-025\]/);
});

test("fix: sin columna uid no se inventa propuesta (baja a revisión manual)", () => {
  const s3 = {
    schema: "public",
    tables: [{ name: "cosas", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [
      { table: "cosas", name: "todo abierto", cmd: "SELECT", permissive: "PERMISSIVE", qual: "true", withCheck: null, roles: ["authenticated"] },
    ],
    grants: [{ table: "cosas", grantee: "authenticated", privilege: "SELECT" }],
    functions: [],
    columns: [{ table: "cosas", column: "id" }],
  };
  assert.equal(detectUidColumn(s3, "cosas"), null);
  const sql = renderFixSql(s3, runChecks(s3));
  // Sin propuesta: ningún DROP/CREATE para esa política (el remedio textual
  // del hallazgo sí puede mencionar auth.uid() como orientación manual).
  assert.doesNotMatch(sql, /DROP POLICY IF EXISTS "todo abierto"/);
  assert.doesNotMatch(sql, /CREATE POLICY "todo abierto"/);
  assert.match(sql, /\[RLS-002\]/); // en la sección de revisión manual
});

test("fix: tenant_id no se usa como columna uid", () => {
  const s4 = {
    schema: "public",
    tables: [{ name: "t", rlsEnabled: true, rlsForced: true, hasPk: true, owner: "postgres" }],
    policies: [],
    grants: [],
    functions: [],
    columns: [{ table: "t", column: "tenant_id" }],
  };
  assert.equal(detectUidColumn(s4, "t"), null);
});

test("fix: hallazgos info no aparecen; sin hallazgos, archivo explícito", () => {
  const onlyInfo = [
    { checkId: "RLS-020", severity: "info", title: "ok", table: "t", detail: "bien", fix: null },
  ];
  const sql = renderFixSql(snap, onlyInfo);
  assert.match(sql, /Sin hallazgos accionables/);
  assert.doesNotMatch(sql, /RLS-020/);
});

test("fix: cada hallazgo accionable del fixture aparece en el archivo", () => {
  const findings = runChecks(snap);
  const sql = renderFixSql(snap, findings);
  const actionable = findings.filter((f) => f.severity !== "info");
  for (const f of actionable) {
    assert.ok(
      sql.includes(f.checkId),
      `${f.checkId} (${f.table}) no aparece en el fix SQL`
    );
  }
});

test("CLI --fix-out escribe el archivo y no cambia el gate (exit 1 en vulnerable)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "supa-audit-fix-"));
  const out = join(dir, "fix.sql");
  let code = 0;
  try {
    await run(process.execPath, [cli, "--fixture", fixture, "--fix-out", out]);
  } catch (err) {
    code = err.code;
  }
  assert.equal(code, 1);
  const sql = await readFile(out, "utf8");
  assert.match(sql, /ALTER TABLE "public"\."profiles" ENABLE ROW LEVEL SECURITY;/);
  assert.match(sql, /REVOKE SELECT, INSERT ON "public"\."profiles" FROM anon;/);
  assert.match(sql, /GRANT SELECT ON "public"\."internal_notes" TO "authenticated";/);
  assert.match(sql, /-- DROP POLICY IF EXISTS "Enable read access for all users"/);
});

test("CLI --fix-out con ruta inválida falla con exit 2", async () => {
  let code = 0;
  try {
    await run(process.execPath, [
      cli,
      "--fixture",
      fixture,
      "--fix-out",
      "/no-existe/fix.sql",
    ]);
  } catch (err) {
    code = err.code;
  }
  assert.equal(code, 2);
});
