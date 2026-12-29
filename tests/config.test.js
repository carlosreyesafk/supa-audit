// Tests de configuración (v0.9.0) — node:test, sin dependencias.
// La config decide qué gate corre: un typo que apague un check en silencio
// sería peor que no tener gate, así que lo inválido falla fuerte.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  loadConfig,
  resolveConfig,
  applyConfig,
  parseIdList,
} from "../src/config.js";
import { CHECKS, runChecks } from "../src/checks.js";
import { loadFixture } from "../src/introspect.js";

const run = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "src", "cli.js");
const fixture = join(root, "tests", "fixtures", "vulnerable.json");

async function tmpConfig(objOrRaw) {
  const dir = await mkdtemp(join(tmpdir(), "supa-audit-config-"));
  const path = join(dir, ".supa-audit.json");
  await writeFile(path, typeof objOrRaw === "string" ? objOrRaw : JSON.stringify(objOrRaw), "utf8");
  return path;
}

async function cliJson(...extra) {
  // El gate devuelve exit 1 con hallazgos: eso también es JSON válido.
  try {
    const { stdout } = await run(process.execPath, [cli, "--fixture", fixture, "--format", "json", ...extra]);
    return JSON.parse(stdout);
  } catch (err) {
    if (err.code === 1 && err.stdout) return JSON.parse(err.stdout);
    throw err;
  }
}

async function cliExit(...extra) {
  try {
    await run(process.execPath, [cli, "--fixture", fixture, "--format", "json", ...extra]);
    return 0;
  } catch (err) {
    return err.code;
  }
}

test("config: exclude quita esos checks sin tocar el catálogo", async () => {
  const path = await tmpConfig({ exclude: ["RLS-001", "RLS-018"] });
  const config = await loadConfig(path);
  const applied = applyConfig(CHECKS, config);
  assert.equal(applied.length, CHECKS.length - 2);
  assert.ok(!applied.some((c) => c.id === "RLS-001"));
  assert.equal(CHECKS.length, 27, "el catálogo original no se muta");
});

test("config: only restringe y severity 'off' apaga, downgrade cambia el gate", async () => {
  const applied = applyConfig(CHECKS, {
    only: ["RLS-001", "RLS-012"],
    severity: { "RLS-001": "low", "RLS-012": "off" },
  });
  assert.deepEqual(applied.map((c) => c.id), ["RLS-001"]);
  assert.equal(applied[0].severity, "low");
});

test("config: parseIdList tolera espacios y comas colgantes", () => {
  assert.deepEqual(parseIdList("RLS-001, RLS-018,"), ["RLS-001", "RLS-018"]);
  assert.deepEqual(parseIdList(""), []);
});

test("config: lo inválido falla — JSON roto, clave, ID y severidad", async () => {
  await assert.rejects(loadConfig(await tmpConfig("{no-json")), /JSON roto/);
  await assert.rejects(loadConfig(await tmpConfig({ nope: true })), /clave desconocida/);
  await assert.rejects(loadConfig(await tmpConfig({ exclude: ["RLS-999"] })), /check desconocido/);
  await assert.rejects(loadConfig(await tmpConfig({ severity: { "RLS-001": "fatal" } })), /severidad inválida/);
  await assert.rejects(loadConfig(await tmpConfig({ only: "RLS-001" })), /lista de IDs/);
  await assert.rejects(loadConfig(join(root, "no-existe.json")), /No se pudo leer/);
});

test("config: un flag CLI no vacío gana sobre el archivo", async () => {
  const path = await tmpConfig({ exclude: ["RLS-001"] });
  const config = await resolveConfig({ configPath: path, exclude: "RLS-018" });
  assert.deepEqual(config.exclude, ["RLS-018"]);
  await assert.rejects(
    resolveConfig({ configPath: path, only: "RLS-999" }),
    /check desconocido/
  );
});

test("cli: --exclude y --only filtran los hallazgos reales", async () => {
  const base = await cliJson();
  const excluded = await cliJson("--exclude", "RLS-001");
  assert.equal(excluded.findings.length, base.findings.length - 1);
  assert.ok(!excluded.findings.some((f) => f.checkId === "RLS-001"));
  const only = await cliJson("--only", "RLS-001");
  assert.equal(only.findings.length, 1);
  assert.equal(only.findings[0].checkId, "RLS-001");
});

test("cli: severity 'off' en archivo + --only cambia el gate (exit 0)", async () => {
  // RLS-001 es critical en el fixture; apagado por config, el gate high pasa.
  const path = await tmpConfig({ severity: { "RLS-001": "off" } });
  const exit = await cliExit("--config", path, "--only", "RLS-001", "--fail-on", "high");
  assert.equal(exit, 0);
  const downgraded = await tmpConfig({ severity: { "RLS-001": "low" } });
  assert.equal(await cliExit("--config", downgraded, "--only", "RLS-001", "--fail-on", "high"), 0);
  assert.equal(await cliExit("--only", "RLS-001", "--fail-on", "high"), 1, "sin config, el critical sigue fallando");
});

test("cli: config inválida o ID inventado en flag = exit 2, nunca pase silencioso", async () => {
  const bad = await tmpConfig({ exclude: ["RLS-999"] });
  assert.equal(await cliExit("--config", bad), 2);
  assert.equal(await cliExit("--exclude", "RLS-999"), 2);
  assert.equal(await cliExit("--config", join(root, "no-existe.json")), 2);
});

test("cli: findings con config siguen siendo los mismos objetos (sin filtro fantasma)", async () => {
  const snap = await loadFixture(fixture);
  const findings = runChecks(snap, applyConfig(CHECKS, { exclude: ["RLS-020"] }));
  assert.ok(!findings.some((f) => f.checkId === "RLS-020"));
  assert.ok(findings.length > 0);
});
