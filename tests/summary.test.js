// supa-audit — tests del resumen Markdown para GitHub Actions.

import test from "node:test";
import assert from "node:assert/strict";
import { loadFixture } from "../src/introspect.js";
import { runChecks } from "../src/checks.js";
import { runFuzz } from "../src/fuzz.js";
import { renderSummary } from "../src/summary.js";

test("clean fixture: resumen dice limpio y sin tabla de hallazgos", async () => {
  const snap = await loadFixture("tests/fixtures/clean.json");
  const findings = runChecks(snap);
  assert.equal(findings.filter((f) => f.severity !== "info").length, 0);
  const md = renderSummary(snap, findings, runFuzz(snap));
  assert.match(md, /Limpio: 0 hallazgos accionables/);
  assert.doesNotMatch(md, /Hallazgos critical \/ high/);
  assert.match(md, /Fuzz cross-tenant/);
});

test("vulnerable fixture: resumen cuenta severidades y lista critical/high con fix", async () => {
  const snap = await loadFixture("tests/fixtures/vulnerable.json");
  const findings = runChecks(snap);
  const md = renderSummary(snap, findings, runFuzz(snap));
  assert.match(md, /critical \| 2/);
  assert.match(md, /high \| 5/);
  assert.match(md, /RLS-001/);
  assert.match(md, /fix|Fix/);
  // Sin ANSI: el resumen es Markdown plano para el Summary de GitHub.
  assert.doesNotMatch(md, /\x1b\[/);
});

test("fuzz con fugas: la tabla de fugas nombra tabla y operación", async () => {
  const snap = await loadFixture("tests/fixtures/vulnerable.json");
  const md = renderSummary(snap, runChecks(snap), runFuzz(snap));
  assert.match(md, /fuga\(s\)/);
  assert.match(md, /\| posts \| SELECT \|/);
});
