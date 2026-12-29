// Tests de --snapshot-out — node:test, sin dependencias.
// Corre el CLI real contra el fixture vulnerable, guarda el snapshot y
// verifica que el archivo guardado re-audita exactamente igual: mismo
// número de tablas/políticas y mismo número de hallazgos accionables.
// Así el flujo "captura en vivo una vez → CI sin credenciales" queda
// cubierto de punta a punta, no solo el render.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { runChecks } from "../src/checks.js";
import { loadFixture } from "../src/introspect.js";

const run = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "src", "cli.js");
const fixture = join(root, "tests", "fixtures", "vulnerable.json");

test("--snapshot-out guarda un snapshot re-auditable idéntico", async () => {
  const dir = await mkdtemp(join(tmpdir(), "supa-audit-snapshot-"));
  const out = join(dir, "snap.json");

  // El fixture vulnerable tiene hallazgos >= low, así que el gate sale 1.
  // execFile rechaza en exit != 0: se captura el error y se sigue con el archivo.
  let code = 0;
  try {
    await run(process.execPath, [
      cli,
      "--fixture",
      fixture,
      "--format",
      "json",
      "--snapshot-out",
      out,
    ]);
  } catch (err) {
    code = err.code;
  }
  assert.equal(code, 1);

  const saved = JSON.parse(await readFile(out, "utf8"));
  const original = JSON.parse(await readFile(fixture, "utf8"));
  assert.equal(saved.tables.length, original.tables.length);
  assert.equal(saved.policies.length, original.policies.length);
  assert.equal(saved.schema, original.schema);

  // El snapshot guardado, cargado como fixture, da los mismos hallazgos.
  await writeFile(join(dir, "reload.json"), JSON.stringify(saved), "utf8");
  const before = runChecks(await loadFixture(fixture)).filter(
    (f) => f.severity !== "info"
  );
  const after = runChecks(await loadFixture(join(dir, "reload.json"))).filter(
    (f) => f.severity !== "info"
  );
  assert.equal(after.length, before.length);
  assert.deepEqual(
    after.map((f) => f.checkId).sort(),
    before.map((f) => f.checkId).sort()
  );
});

test("--snapshot-out con ruta inválida falla con exit 2", async () => {
  let code = 0;
  try {
    await run(process.execPath, [
      cli,
      "--fixture",
      fixture,
      "--snapshot-out",
      "/no-existe/snap.json",
    ]);
  } catch (err) {
    code = err.code;
  }
  assert.equal(code, 2);
});
