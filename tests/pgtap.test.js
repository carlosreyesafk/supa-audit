// Tests del export pgTAP — node:test, sin dependencias.
import { test } from "node:test";
import assert from "node:assert/strict";
import { renderPgTap, countPgTapTests } from "../src/pgtap.js";
import { runFuzz } from "../src/fuzz.js";
import { loadFixture } from "../src/introspect.js";

const T = (name, rlsEnabled = true) => ({
  schema: "public",
  name,
  rlsEnabled,
  rlsForced: false,
  owner: "postgres",
  hasPk: true,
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

test("plan == número de tests generados", () => {
  const sql = renderPgTap({
    schema: "public",
    source: "test",
    tables: [T("posts")],
    policies: [P("posts", "p", "SELECT", { qual: "(auth.uid() = user_id)" })],
    grants: [],
    functions: [],
    columns: [
      { schema: "public", table: "posts", column: "user_id", dataType: "uuid" },
    ],
  });
  const plan = Number(sql.match(/SELECT plan\((\d+)\);/)[1]);
  assert.equal(plan, countPgTapTests(sql));
  assert.ok(plan >= 3); // RLS + políticas + 1 aislamiento
});

test("tests de estructura por tabla + aislamiento con columna dueño", () => {
  const sql = renderPgTap({
    schema: "public",
    source: "test",
    tables: [T("posts")],
    policies: [P("posts", "p", "SELECT", { qual: "(auth.uid() = user_id)" })],
    grants: [],
    functions: [],
    columns: [
      { schema: "public", table: "posts", column: "user_id", dataType: "uuid" },
    ],
  });
  assert.match(sql, /RLS enabled on public\.posts/);
  assert.match(sql, /has at least one policy/);
  assert.match(sql, /SET LOCAL ROLE authenticated/);
  assert.match(sql, /attacker cannot SELECT victim rows in public\.posts/);
  assert.match(sql, /VICTIM_UUID/);
  assert.match(sql, /ATTACKER_UUID/);
  assert.match(sql, /SELECT \* FROM finish\(\);/);
  assert.match(sql, /ROLLBACK;/);
});

test("sin columna dueño: no hay tests de aislamiento, solo estructura", () => {
  const sql = renderPgTap({
    schema: "public",
    source: "test",
    tables: [T("logs")],
    policies: [],
    grants: [],
    functions: [],
    columns: [],
  });
  assert.match(sql, /sin tablas con columna dueño detectable/);
  assert.doesNotMatch(sql, /attacker cannot SELECT/);
});

test("fixture vulnerable: posts con LEAK sale marcado como fallo esperado", async () => {
  const fixture = await loadFixture("tests/fixtures/vulnerable.json");
  const fuzz = runFuzz(fixture);
  const sql = renderPgTap(fixture, fuzz);
  assert.match(
    sql,
    /posts \(dueño: user_id\) — FUZZ: LEAK/
  );
  assert.match(sql, /internal_notes \(dueño: user_id\)/);
  assert.doesNotMatch(sql, /internal_notes \(dueño: user_id\) — FUZZ: LEAK/);
  const plan = Number(sql.match(/SELECT plan\((\d+)\);/)[1]);
  assert.equal(plan, countPgTapTests(sql));
  // 5 tablas × 2 estructura + 3 aislamientos (posts, comments, internal_notes)
  assert.equal(plan, 13);
});
