// Tests de export SARIF — node:test, sin dependencias.
// Contra el fixture vulnerable real: 23 hallazgos accionables, niveles
// mapeados a SARIF (critical/high → error, medium → warning, low → note),
// una regla por check distinto, sin hallazgos "info" como resultados.
// Y el CLI real con --format sarif emite JSON parseable con ese mismo
// contenido (punta a punta, no solo el render).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { runChecks } from "../src/checks.js";
import { loadFixture } from "../src/introspect.js";
import { renderSarif } from "../src/sarif.js";

const run = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "src", "cli.js");
const fixture = join(root, "tests", "fixtures", "vulnerable.json");

test("SARIF: estructura 2.1.0, niveles y reglas por check", async () => {
  const snap = await loadFixture(fixture);
  const findings = runChecks(snap);
  const doc = JSON.parse(renderSarif(snap, findings));

  assert.equal(doc.version, "2.1.0");
  assert.equal(doc.runs.length, 1);
  assert.equal(doc.runs[0].tool.driver.name, "supa-audit");

  const results = doc.runs[0].results;
  const actionable = findings.filter((f) => f.severity !== "info");
  assert.equal(results.length, actionable.length);
  assert.equal(results.length, 23);

  // Niveles SARIF según severidad.
  const byId = Object.fromEntries(results.map((r) => [r.ruleId, r]));
  assert.equal(byId["RLS-001"].level, "error"); // critical
  assert.equal(byId["RLS-004"].level, "error"); // high
  const medium = results.find((r) => r.properties.severity === "medium");
  assert.equal(medium.level, "warning");
  const low = results.find((r) => r.properties.severity === "low");
  assert.equal(low.level, "note");

  // Nada "info" entre resultados ni reglas.
  assert.ok(!results.some((r) => r.properties.severity === "info"));

  // Una regla por check distinto, con su severidad en properties.
  const rules = doc.runs[0].tool.driver.rules;
  const distinct = [...new Set(actionable.map((f) => f.checkId))];
  assert.deepEqual(
    rules.map((r) => r.id).sort(),
    distinct.sort()
  );
  assert.equal(rules.find((r) => r.id === "RLS-001").properties.severity, "critical");

  // Ubicación: la tabla auditada, no un archivo inventado.
  assert.equal(
    byId["RLS-001"].locations[0].physicalLocation.artifactLocation.uri,
    "supabase/public/profiles"
  );
  // El mensaje lleva el remedio para actuar sin abrir otro reporte.
  assert.match(byId["RLS-001"].message.text, /ENABLE ROW LEVEL SECURITY/);
});

test("SARIF: fixture limpio da 0 resultados", async () => {
  const snap = await loadFixture(join(root, "tests", "fixtures", "clean.json"));
  const doc = JSON.parse(renderSarif(snap, runChecks(snap)));
  assert.equal(doc.runs[0].results.length, 0);
});

test("CLI --format sarif emite SARIF válido (exit 1 por el gate)", async () => {
  let stdout = "";
  let code = 0;
  try {
    const res = await run(process.execPath, [
      cli,
      "--fixture",
      fixture,
      "--format",
      "sarif",
    ]);
    stdout = res.stdout;
  } catch (err) {
    code = err.code;
    stdout = err.stdout;
  }
  assert.equal(code, 1);
  const doc = JSON.parse(stdout);
  assert.equal(doc.version, "2.1.0");
  assert.equal(doc.runs[0].results.length, 23);
});
