// Tests del motor de checks — node:test, sin dependencias.
import { test } from "node:test";
import assert from "node:assert/strict";
import { runChecks, CHECKS } from "../src/checks.js";
import { exceedsThreshold } from "../src/report.js";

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
const snap = (tables = [], policies = [], grants = [], functions = []) => ({
  schema: "public",
  tables,
  policies,
  grants,
  functions,
});
const ids = (findings) => findings.map((f) => f.checkId);

test("catálogo: 20 checks registrados", () => {
  assert.equal(CHECKS.length, 20);
  assert.deepEqual(
    [...new Set(CHECKS.map((c) => c.id))].length,
    20,
    "ids únicos"
  );
});

test("RLS-001: tabla sin RLS", () => {
  const f = runChecks(snap([T("leads", false)]));
  assert.ok(ids(f).includes("RLS-001"));
  assert.equal(f.find((x) => x.checkId === "RLS-001").severity, "critical");
});

test("RLS-002/003: USING (true) en SELECT y en ALL", () => {
  const f = runChecks(
    snap(
      [T("a"), T("b")],
      [
        P("a", "p1", "SELECT", { qual: "true" }),
        P("b", "p2", "ALL", { qual: "true" }),
      ]
    )
  );
  const byTable = (id, t) =>
    f.find((x) => x.checkId === id && x.table === t);
  assert.ok(byTable("RLS-002", "a"));
  assert.ok(byTable("RLS-002", "b")); // ALL cubre SELECT
  assert.ok(byTable("RLS-003", "b"));
  assert.ok(!byTable("RLS-003", "a"));
});

test("RLS-004: WITH CHECK (true) en escritura", () => {
  const f = runChecks(
    snap([T("a")], [P("a", "p", "INSERT", { withCheck: "true" })])
  );
  assert.ok(ids(f).includes("RLS-004"));
});

test("RLS-005: RLS sin políticas", () => {
  const f = runChecks(snap([T("lonely")]));
  assert.ok(ids(f).includes("RLS-005"));
});

test("RLS-006: anon con grants y sin RLS", () => {
  const f = runChecks(
    snap([T("pub", false)], [], [
      { schema: "public", table: "pub", grantee: "anon", privilege: "SELECT" },
    ])
  );
  const hit = f.find((x) => x.checkId === "RLS-006");
  assert.ok(hit && hit.detail.includes("anon"));
});

test("RLS-007/008: INSERT y UPDATE sin WITH CHECK", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [
        P("a", "ins", "INSERT", { qual: "(auth.uid() = user_id)" }),
        P("a", "upd", "UPDATE", { qual: "(auth.uid() = user_id)" }),
      ]
    )
  );
  assert.ok(ids(f).includes("RLS-007"));
  assert.ok(ids(f).includes("RLS-008"));
  // con WITH CHECK no dispara
  const f2 = runChecks(
    snap(
      [T("a")],
      [
        P("a", "ins", "INSERT", {
          qual: "(auth.uid() = user_id)",
          withCheck: "(auth.uid() = user_id)",
        }),
      ]
    )
  );
  assert.ok(!ids(f2).includes("RLS-007"));
});

test("RLS-009: política que no menciona al caller", () => {
  const f = runChecks(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(tenant_id = 5)" })])
  );
  assert.ok(ids(f).includes("RLS-009"));
  const f2 = runChecks(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  assert.ok(!ids(f2).includes("RLS-009"));
});

test("RLS-010: rol public en la política", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)", roles: ["public"] })]
    )
  );
  assert.ok(ids(f).includes("RLS-010"));
});

test("RLS-011: falta política de DELETE", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [
        P("a", "s", "SELECT", { qual: "(auth.uid() = user_id)" }),
        P("a", "i", "INSERT", {
          qual: "(auth.uid() = user_id)",
          withCheck: "(auth.uid() = user_id)",
        }),
      ]
    )
  );
  assert.ok(ids(f).includes("RLS-011"));
});

test("RLS-012: políticas permisivas duplicadas se suman", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [
        P("a", "p1", "SELECT", { qual: "(auth.uid() = user_id)" }),
        P("a", "p2", "SELECT", { qual: "(auth.uid() = user_id)" }),
      ]
    )
  );
  const hit = f.find((x) => x.checkId === "RLS-012");
  assert.ok(hit && hit.detail.includes("UNIÓN"));
});

test("RLS-013: grant sin política que lo cubra", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)", roles: ["anon"] })],
      [{ schema: "public", table: "a", grantee: "authenticated", privilege: "SELECT" }]
    )
  );
  assert.ok(ids(f).includes("RLS-013"));
});

test("RLS-014: RLS no forzado", () => {
  const f = runChecks(snap([T("a")], [P("a", "p", "SELECT", { qual: "true" })]));
  assert.ok(ids(f).includes("RLS-014"));
  const f2 = runChecks(
    snap([T("a", true, { rlsForced: true })], [P("a", "p", "SELECT", { qual: "true" })])
  );
  assert.ok(!ids(f2).includes("RLS-014"));
});

test("RLS-015: SECURITY DEFINER sin search_path", () => {
  const f = runChecks(
    snap([], [], [], [
      {
        schema: "public",
        name: "evil",
        securityDefiner: true,
        owner: "postgres",
        hasSearchPath: false,
      },
    ])
  );
  assert.ok(ids(f).includes("RLS-015"));
});

test("RLS-016: parseo manual del rol en el JWT", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "((auth.jwt() ->> 'role') = 'admin')" })]
    )
  );
  assert.ok(ids(f).includes("RLS-016"));
});

test("RLS-017: tabla sin primary key", () => {
  const f = runChecks(snap([T("a", true, { hasPk: false })]));
  assert.ok(ids(f).includes("RLS-017"));
});

test("RLS-018: nombre de template por defecto de Supabase", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "Enable read access for all users", "SELECT", { qual: "(auth.uid() = user_id)" })]
    )
  );
  assert.ok(ids(f).includes("RLS-018"));
});

test("RLS-019: USING/WITH CHECK inconsistentes", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [
        P("a", "p", "UPDATE", {
          qual: "(auth.uid() = user_id)",
          withCheck: "(tenant_id = 5)",
        }),
      ]
    )
  );
  assert.ok(ids(f).includes("RLS-019"));
});

test("RLS-020: refuerzo positivo con auth.uid()", () => {
  const f = runChecks(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  const hit = f.find((x) => x.checkId === "RLS-020");
  assert.ok(hit && hit.severity === "info");
});

test("orden: critical antes que high antes que medium", () => {
  const f = runChecks(
    snap(
      [T("a", false), T("b")],
      [
        P("b", "p", "SELECT", { qual: "true" }),
        P("b", "q", "SELECT", { qual: "(tenant_id = 1)" }),
      ]
    )
  );
  const order = ids(f).filter((id) =>
    ["RLS-001", "RLS-002", "RLS-009"].includes(id)
  );
  assert.deepEqual(order.slice(0, 3), ["RLS-001", "RLS-002", "RLS-009"]);
});

test("exceedsThreshold: exit codes para CI", () => {
  const f = runChecks(snap([T("a", false)]));
  assert.equal(exceedsThreshold(f, "low"), true);
  assert.equal(exceedsThreshold(f, "critical"), true);
  assert.equal(exceedsThreshold([], "low"), false);
  const onlyInfo = runChecks(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" })])
  ).filter((x) => x.severity === "info");
  assert.equal(exceedsThreshold(onlyInfo, "low"), false);
});
