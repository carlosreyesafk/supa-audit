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

test("catálogo: 27 checks registrados", () => {
  assert.equal(CHECKS.length, 27);
  assert.deepEqual(
    [...new Set(CHECKS.map((c) => c.id))].length,
    27,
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

test("RLS-025: política permisiva sin USING (SELECT/DELETE/ALL, no INSERT)", () => {
  const f = runChecks(
    snap(
      [T("a"), T("b"), T("c"), T("d"), T("e")],
      [
        P("a", "sin using select", "SELECT"), // qual null por defecto
        P("b", "sin using delete", "DELETE", { qual: "" }),
        P("c", "sin using all", "ALL"),
        P("d", "insert sin using", "INSERT"), // USING no aplica a INSERT
        P("e", "restrictiva sin using", "SELECT", { permissive: "RESTRICTIVE" }),
      ]
    )
  );
  const byTable = (id, t) =>
    f.find((x) => x.checkId === id && x.table === t);
  assert.ok(byTable("RLS-025", "a"));
  assert.ok(byTable("RLS-025", "b"));
  assert.ok(byTable("RLS-025", "c"));
  assert.ok(!byTable("RLS-025", "d"));
  assert.ok(!byTable("RLS-025", "e"));
  assert.equal(byTable("RLS-025", "a").severity, "critical");
  // Con USING acotado no dispara.
  const f2 = runChecks(
    snap([T("a")], [P("a", "ok", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  assert.ok(!ids(f2).includes("RLS-025"));
});

test("RLS-026: USING (true) en UPDATE/DELETE (no SELECT, no restrictiva)", () => {
  const f = runChecks(
    snap(
      [T("a"), T("b"), T("c"), T("d"), T("e"), T("f")],
      [
        P("a", "upd abierto", "UPDATE", { qual: "true" }),
        P("b", "del abierto", "DELETE", { qual: "true" }),
        P("c", "todo abierto", "ALL", { qual: "true" }),
        P("d", "sel abierto", "SELECT", { qual: "true" }),
        P("e", "upd acotado", "UPDATE", { qual: "(auth.uid() = user_id)" }),
        P("f", "upd restrictivo", "UPDATE", { qual: "true", permissive: "RESTRICTIVE" }),
      ]
    )
  );
  const byTable = (id, t) =>
    f.find((x) => x.checkId === id && x.table === t);
  assert.ok(byTable("RLS-026", "a"));
  assert.ok(byTable("RLS-026", "b"));
  assert.ok(byTable("RLS-026", "c")); // ALL cubre UPDATE/DELETE, igual que RLS-002/003
  assert.ok(byTable("RLS-003", "c"));
  assert.ok(!byTable("RLS-026", "d")); // SELECT lo cubre RLS-002, no este
  assert.ok(!byTable("RLS-026", "e"));
  assert.ok(!byTable("RLS-026", "f"));
  assert.equal(byTable("RLS-026", "a").severity, "critical");
});

test("RLS-027: WITH CHECK sin caller en INSERT/UPDATE/ALL", () => {
  const f = runChecks(
    snap(
      [T("a"), T("b"), T("c"), T("d"), T("e"), T("f"), T("g")],
      [
        P("a", "ins genérico", "INSERT", { withCheck: "(status = 'draft')" }),
        P("b", "upd escapa", "UPDATE", {
          qual: "(auth.uid() = user_id)",
          withCheck: "(tenant_id IS NOT NULL)",
        }),
        P("c", "todo genérico", "ALL", { withCheck: "(is_published = true)" }),
        P("d", "ins acotado", "INSERT", { withCheck: "(auth.uid() = user_id)" }),
        P("e", "upd true", "UPDATE", { withCheck: "true" }),
        P("f", "upd sin check", "UPDATE"),
        P("g", "ins restrictivo", "INSERT", {
          permissive: "RESTRICTIVE",
          withCheck: "(status = 'draft')",
        }),
      ]
    )
  );
  const byTable = (id, t) =>
    f.find((x) => x.checkId === id && x.table === t);
  assert.ok(byTable("RLS-027", "a"));
  assert.ok(byTable("RLS-027", "b")); // USING acotado no salva un WITH CHECK abierto
  assert.ok(byTable("RLS-027", "c"));
  assert.ok(!byTable("RLS-027", "d"));
  assert.ok(!byTable("RLS-027", "e")); // true lo cubre RLS-004
  assert.ok(!byTable("RLS-027", "f")); // ausente lo cubren RLS-007/008
  assert.ok(!byTable("RLS-027", "g"));
  assert.equal(byTable("RLS-027", "a").severity, "high");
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

test("RLS-021: solo políticas restrictivas, nadie pasa", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "r", "SELECT", { permissive: "RESTRICTIVE", qual: "(auth.uid() = user_id)" })]
    )
  );
  assert.ok(ids(f).includes("RLS-021"));
  const f2 = runChecks(
    snap(
      [T("a")],
      [
        P("a", "r", "SELECT", { permissive: "RESTRICTIVE", qual: "(auth.uid() = user_id)" }),
        P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" }),
      ]
    )
  );
  assert.ok(!ids(f2).includes("RLS-021"));
  // sin políticas no dispara (eso es RLS-005)
  assert.ok(!ids(runChecks(snap([T("a")]))).includes("RLS-021"));
});

test("RLS-022: política para service_role nunca aplica", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)", roles: ["service_role"] })]
    )
  );
  assert.ok(ids(f).includes("RLS-022"));
  const f2 = runChecks(
    snap([T("a")], [P("a", "p", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  assert.ok(!ids(f2).includes("RLS-022"));
});

test("RLS-023: tabla con políticas pero sin SELECT", () => {
  const f = runChecks(
    snap(
      [T("a")],
      [P("a", "i", "INSERT", { qual: "(auth.uid() = user_id)", withCheck: "(auth.uid() = user_id)" })]
    )
  );
  assert.ok(ids(f).includes("RLS-023"));
  const f2 = runChecks(
    snap([T("a")], [P("a", "s", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  assert.ok(!ids(f2).includes("RLS-023"));
  assert.ok(!ids(runChecks(snap([T("a")]))).includes("RLS-023"));
});

test("RLS-024: políticas sin grants a ningún rol de app", () => {
  const f = runChecks(
    snap([T("a")], [P("a", "s", "SELECT", { qual: "(auth.uid() = user_id)" })])
  );
  assert.ok(ids(f).includes("RLS-024"));
  const f2 = runChecks(
    snap(
      [T("a")],
      [P("a", "s", "SELECT", { qual: "(auth.uid() = user_id)" })],
      [{ schema: "public", table: "a", grantee: "authenticated", privilege: "SELECT" }]
    )
  );
  assert.ok(!ids(f2).includes("RLS-024"));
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
