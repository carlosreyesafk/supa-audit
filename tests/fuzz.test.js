// Tests del fuzz cross-tenant — node:test, sin dependencias.
import { test } from "node:test";
import assert from "node:assert/strict";
import { runFuzz, fuzzAttempt, detectOwnerColumn } from "../src/fuzz.js";
import { loadFixture } from "../src/introspect.js";

const T = (name, rlsEnabled = true, extra = {}) => ({
  schema: "public",
  name,
  rlsEnabled,
  rlsForced: false,
  owner: "postgres",
  hasPk: true,
  ...extra,
});
const P = (table, name, cmd, extra = {}) => ({
  schema: "public",
  table,
  name,
  permissive: "PERMISSIVE",
  roles: ["authenticated"],
  cmd,
  qual: null,
  withCheck: null,
  ...extra,
});
const snap = (tables = [], policies = [], grants = [], functions = [], columns = []) => ({
  schema: "public",
  tables,
  policies,
  grants,
  functions,
  columns,
});
const G = (table, grantee, privilege) => ({
  schema: "public",
  table,
  grantee,
  privilege,
});

test("sin RLS: todo intento es LEAK", () => {
  const r = fuzzAttempt(snap([T("open", false)]), "open", "SELECT");
  assert.equal(r.verdict, "LEAK");
  assert.match(r.reason, /RLS deshabilitado/);
});

test("RLS sin políticas: BLOCKED (niega todo)", () => {
  const r = fuzzAttempt(snap([T("lonely")]), "lonely", "SELECT");
  assert.equal(r.verdict, "BLOCKED");
});

test("USING (true): LEAK en lectura", () => {
  const r = fuzzAttempt(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "true" })]),
    "a",
    "SELECT"
  );
  assert.equal(r.verdict, "LEAK");
  assert.match(r.reason, /"p"/);
});

test("auth.uid() = user_id: BLOCKED", () => {
  const r = fuzzAttempt(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" })]),
    "a",
    "SELECT"
  );
  assert.equal(r.verdict, "BLOCKED");
});

test("filtro solo por rol JWT: LEAK (cualquier autenticado pasa)", () => {
  const r = fuzzAttempt(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "((auth.jwt() ->> 'role') = 'authenticated')" })]
    ),
    "a",
    "SELECT"
  );
  assert.equal(r.verdict, "LEAK");
});

test("constante tenant_id = 5: UNKNOWN (depende del atacante)", () => {
  const r = fuzzAttempt(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(tenant_id = 5)" })]),
    "a",
    "SELECT"
  );
  assert.equal(r.verdict, "UNKNOWN");
});

test("INSERT sin WITH CHECK: LEAK; con WITH CHECK de dueño: BLOCKED", () => {
  const leak = fuzzAttempt(
    snap([T("a")], [P("a", "p", "INSERT", { qual: "(auth.uid() = user_id)" })]),
    "a",
    "INSERT"
  );
  assert.equal(leak.verdict, "LEAK");
  const blocked = fuzzAttempt(
    snap(
      [T("a")],
      [P("a", "p", "INSERT", { withCheck: "(auth.uid() = user_id)" })]
    ),
    "a",
    "INSERT"
  );
  assert.equal(blocked.verdict, "BLOCKED");
});

test("UPDATE: USING ata pero WITH CHECK abierto → LEAK (la fila escapa)", () => {
  const r = fuzzAttempt(
    snap(
      [T("a")],
      [
        P("a", "p", "UPDATE", {
          qual: "(auth.uid() = user_id)",
          withCheck: "true",
        }),
      ]
    ),
    "a",
    "UPDATE"
  );
  assert.equal(r.verdict, "LEAK");
  assert.match(r.reason, /WITH CHECK/);
});

test("UPDATE sin WITH CHECK hereda el USING (no es LEAK falso)", () => {
  const r = fuzzAttempt(
    snap(
      [T("a")],
      [P("a", "p", "UPDATE", { qual: "(auth.uid() = user_id)" })]
    ),
    "a",
    "UPDATE"
  );
  assert.equal(r.verdict, "BLOCKED");
});

test("una permisiva que filtra + otra abierta: LEAK (OR de Postgres)", () => {
  const r = fuzzAttempt(
    snap(
      [T("a")],
      [
        P("a", "buena", "SELECT", { qual: "(auth.uid() = user_id)" }),
        P("a", "mala", "SELECT", { qual: "true" }),
      ]
    ),
    "a",
    "SELECT"
  );
  assert.equal(r.verdict, "LEAK");
  assert.match(r.reason, /"mala"/);
});

test("detectOwnerColumn: de columns, o inferida de políticas", () => {
  const s1 = snap([T("a")], [], [], [], [
    { schema: "public", table: "a", column: "tenant_id", dataType: "bigint" },
  ]);
  assert.equal(detectOwnerColumn(s1, "a"), "tenant_id");
  const s2 = snap(
    [T("b")],
    [P("b", "p", "SELECT", { qual: "(auth.uid() = owner_id)" })]
  );
  assert.equal(detectOwnerColumn(s2, "b"), "owner_id");
  assert.equal(detectOwnerColumn(s2, "sin-datos"), null);
});

test("runFuzz sobre el fixture vulnerable: resumen y casos clave", async () => {
  const fixture = await loadFixture("tests/fixtures/vulnerable.json");
  const { attempts, summary } = runFuzz(fixture);
  assert.equal(summary.tables, 5);
  assert.equal(summary.attempts, 20); // 5 tablas × 4 operaciones
  const at = (table, op) =>
    attempts.find((a) => a.table === table && a.op === op);
  assert.equal(at("profiles", "SELECT").verdict, "LEAK"); // sin RLS
  assert.equal(at("posts", "SELECT").verdict, "LEAK"); // USING true
  assert.equal(at("posts", "INSERT").verdict, "LEAK"); // WITH CHECK true
  assert.equal(at("posts", "UPDATE").verdict, "BLOCKED"); // dueño en ambas
  assert.equal(at("posts", "DELETE").verdict, "BLOCKED"); // sin políticas DELETE
  assert.equal(at("comments", "SELECT").verdict, "LEAK"); // rol JWT pasa
  assert.equal(at("audit_log", "SELECT").verdict, "BLOCKED"); // RLS, cero políticas
  assert.equal(at("internal_notes", "SELECT").verdict, "BLOCKED"); // dueño
  assert.equal(at("posts", "SELECT").ownerColumn, "user_id");
  assert.equal(at("comments", "SELECT").ownerColumn, "tenant_id");
  assert.equal(at("profiles", "SELECT").ownerColumn, null);
  // grants: posts tiene SELECT authenticated; internal_notes no tiene grants
  assert.equal(at("posts", "SELECT").grantGate, "granted");
  assert.match(at("internal_notes", "SELECT").grantGate, /no-grant/);
  assert.ok(summary.leaks >= 6);
  assert.equal(
    summary.leaks + summary.blocked + summary.unknown,
    summary.attempts
  );
});

test("grant gate no oculta el veredicto de la política", () => {
  const { attempts } = runFuzz(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "true" })],
      [] // ningún grant
    )
  );
  const r = attempts.find((a) => a.table === "a" && a.op === "SELECT");
  assert.equal(r.verdict, "LEAK");
  assert.match(r.grantGate, /no-grant/);
});
