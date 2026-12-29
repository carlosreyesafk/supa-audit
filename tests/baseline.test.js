// Tests de modo baseline — node:test, sin dependencias.
// La promesa del feature: con un baseline que cubre toda la deuda actual,
// el gate pasa (exit 0) aunque el fixture sea vulnerable; un hallazgo nuevo
// vuelve a fallar el gate; y un baseline roto es exit 2, nunca un pase
// silencioso. Incluye la prueba punta a punta con el CLI real.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { mkdtemp, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { runChecks } from "../src/checks.js";
import { loadFixture } from "../src/introspect.js";
import {
  findingKey,
  parseBaseline,
  classifyFindings,
} from "../src/baseline.js";

const run = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "src", "cli.js");
const vulnerable = join(root, "tests", "fixtures", "vulnerable.json");
const clean = join(root, "tests", "fixtures", "clean.json");

async function runCli(args) {
  try {
    const { stdout, stderr } = await run("node", [cli, ...args]);
    return { code: 0, stdout, stderr };
  } catch (err) {
    return { code: err.code, stdout: err.stdout ?? "", stderr: err.stderr ?? "" };
  }
}

test("baseline: la clave distingue check, tabla y detalle", () => {
  const a = { checkId: "RLS-001", table: "t1", detail: "x" };
  assert.equal(findingKey(a), findingKey({ ...a }));
  assert.notEqual(findingKey(a), findingKey({ ...a, table: "t2" }));
  assert.notEqual(findingKey(a), findingKey({ ...a, detail: "y" }));
  assert.notEqual(findingKey(a), findingKey({ ...a, checkId: "RLS-002" }));
});

test("baseline: deuda cubierta entera → 0 nuevos; subconjunto → resto nuevo", async () => {
  const snap = await loadFixture(vulnerable);
  const findings = runChecks(snap);
  const actionable = findings.filter((f) => f.severity !== "info");
  assert.ok(actionable.length > 0);

  const full = classifyFindings(findings, findings);
  assert.equal(full.new.length, 0);
  assert.equal(full.known.length, actionable.length);
  assert.equal(full.resolved, 0);
  assert.equal(full.total, actionable.length);

  const only001 = findings.filter((f) => f.checkId === "RLS-001");
  assert.ok(only001.length > 0 && only001.length < actionable.length);
  const partial = classifyFindings(findings, only001);
  assert.equal(partial.known.length, only001.length);
  assert.equal(partial.new.length, actionable.length - only001.length);
  assert.equal(partial.resolved, 0);
});

test("baseline: entradas viejas cuentan como resueltas; info nunca cuenta", async () => {
  const snap = await loadFixture(vulnerable);
  const findings = runChecks(snap);
  const stale = [
    ...findings,
    { checkId: "RLS-999", severity: "high", table: "fantasma", detail: "ya no existe" },
  ];
  const diff = classifyFindings(findings, stale);
  assert.equal(diff.resolved, 1);
  assert.equal(diff.new.length, 0);

  // Un baseline que solo trae infos no genera "resueltos" ni "nuevos".
  const infosOnly = findings.filter((f) => f.severity === "info");
  const diffInfo = classifyFindings(findings, infosOnly);
  assert.equal(diffInfo.resolved, 0);
  assert.equal(
    diffInfo.new.length,
    findings.filter((f) => f.severity !== "info").length
  );
});

test("baseline: parse acepta reporte, objeto baseline y arreglo; rechaza basura", () => {
  const list = [{ checkId: "RLS-001", severity: "critical" }];
  assert.deepEqual(parseBaseline({ findings: list }), list);
  assert.deepEqual(parseBaseline({ baseline: list }), list);
  assert.deepEqual(parseBaseline(list), list);
  assert.throws(() => parseBaseline({}), /hallazgos/);
  assert.throws(() => parseBaseline([{ severity: "high" }]), /checkId/);
  assert.throws(() => parseBaseline("nope"), /hallazgos/);
});

test("CLI: --baseline-out genera un reporte reutilizable como baseline", async () => {
  const dir = await mkdtemp(join(tmpdir(), "supa-baseline-"));
  const out = join(dir, "baseline.json");
  // El fixture vulnerable falla el gate (exit 1), pero el archivo debe existir.
  const r = await runCli(["--fixture", vulnerable, "--format", "json", "--baseline-out", out]);
  assert.equal(r.code, 1);
  const doc = JSON.parse(await readFile(out, "utf8"));
  assert.equal(doc.tool, "supa-audit");
  assert.ok(Array.isArray(doc.findings) && doc.findings.length > 0);
  assert.match(r.stderr, /Baseline guardado/);
});

test("CLI: con baseline completo el gate pasa; con baseline limpio vuelve a fallar", async () => {
  const dir = await mkdtemp(join(tmpdir(), "supa-baseline-"));
  const full = join(dir, "full.json");
  await runCli(["--fixture", vulnerable, "--format", "json", "--baseline-out", full]);

  const covered = await runCli([
    "--fixture", vulnerable, "--format", "json",
    "--fail-on", "critical", "--baseline", full,
  ]);
  assert.equal(covered.code, 0);
  assert.match(covered.stderr, /0 nuevo\(s\)/);
  const doc = JSON.parse(covered.stdout);
  const actionable = doc.findings.filter((f) => f.severity !== "info");
  assert.ok(actionable.length > 0);
  assert.ok(actionable.every((f) => f.baseline === "known"));

  // Baseline del fixture limpio: la deuda vulnerable es toda nueva → falla.
  const cleanBase = join(dir, "clean.json");
  await runCli(["--fixture", clean, "--format", "json", "--baseline-out", cleanBase]);
  const fresh = await runCli([
    "--fixture", vulnerable, "--format", "json",
    "--fail-on", "critical", "--baseline", cleanBase,
  ]);
  assert.equal(fresh.code, 1);
  const freshDoc = JSON.parse(fresh.stdout);
  assert.ok(freshDoc.findings.some((f) => f.baseline === "new" && f.severity === "critical"));
});

test("CLI: baseline inexistente o inválido → exit 2, nunca pase silencioso", async () => {
  const dir = await mkdtemp(join(tmpdir(), "supa-baseline-"));
  const missing = await runCli(["--fixture", vulnerable, "--baseline", join(dir, "nope.json")]);
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /Error de baseline/);

  const bad = join(dir, "bad.json");
  await writeFile(bad, "{esto no es json", "utf8");
  const invalid = await runCli(["--fixture", vulnerable, "--baseline", bad]);
  assert.equal(invalid.code, 2);
  assert.match(invalid.stderr, /Error de baseline/);
});
