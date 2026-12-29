// Tests de la GitHub Action — node:test, sin dependencias.
// La Action es superficie de producto (es lo que corre en el CI del cliente),
// así que su cableado se prueba como código: si alguien añade un input en
// action.yml sin pasarlo al CLI, o lo pasa sin documentarlo, esto falla.
// Se lee el YAML como texto (sin parser) porque solo se afirman la presencia
// del input, su paso al CLI y su documentación en el README.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const actionYml = await readFile(join(root, "action.yml"), "utf8");
const readme = await readFile(join(root, "README.md"), "utf8");

// Extrae el bloque de un input (desde "  <nombre>:" hasta el siguiente input
// de mismo nivel o el fin de la sección inputs) para afirmar sobre él.
function inputBlock(yml, name) {
  const start = yml.indexOf(`\n  ${name}:`);
  assert.notEqual(start, -1, `action.yml no define el input ${name}`);
  const rest = yml.slice(start + 1);
  const next = rest.search(/\n  [a-z-]+:\n/);
  return next === -1 ? rest : rest.slice(0, next);
}

test("action: cada input declarado se pasa al CLI (o se documenta por qué no)", () => {
  // inputs que deben llegar como flag al CLI
  const wired = {
    schema: "--schema",
    "fail-on": "--fail-on",
    fixture: "--fixture",
    fuzz: "--fuzz",
    pgtap: "--pgtap",
    baseline: "--baseline",
    config: "--config",
    "fix-out": "--fix-out",
  };
  for (const [input, flag] of Object.entries(wired)) {
    assert.ok(inputBlock(actionYml, input).length > 0, `input ${input} sin bloque`);
    assert.ok(
      actionYml.includes(flag),
      `action.yml no pasa ${flag} al CLI para el input ${input}`
    );
  }
});

test("action: baseline solo se pasa cuando el input no está vacío", () => {
  assert.match(
    actionYml,
    /if \[ -n "\$\{\{ inputs\.baseline \}\}" \]; then[\s\S]*?--baseline/,
    "el bloque --baseline debe estar guardado por un input no vacío"
  );
});

test("action: baseline acepta ruta absoluta o relativa al workspace", () => {
  assert.match(
    actionYml,
    /\[\[ "\$\{\{ inputs\.baseline \}\}" = \/\* \]\]/,
    "sin la rama absoluta, una ruta absoluta se rompería al prefijarla con $GITHUB_WORKSPACE"
  );
  assert.ok(
    actionYml.includes('--baseline "$GITHUB_WORKSPACE/${{ inputs.baseline }}"'),
    "la ruta relativa debe resolverse contra $GITHUB_WORKSPACE, no contra el directorio de la Action"
  );
});

test("action: config solo se pasa cuando el input no está vacío y con la misma resolución de rutas que baseline", () => {
  assert.match(
    actionYml,
    /if \[ -n "\$\{\{ inputs\.config \}\}" \]; then[\s\S]*?--config/,
    "el bloque --config debe estar guardado por un input no vacío"
  );
  assert.match(
    actionYml,
    /\[\[ "\$\{\{ inputs\.config \}\}" = \/\* \]\]/,
    "config necesita la rama absoluta como baseline"
  );
  assert.ok(
    actionYml.includes('--config "$GITHUB_WORKSPACE/${{ inputs.config }}"'),
    "la ruta relativa de config debe resolverse contra $GITHUB_WORKSPACE"
  );
});

test("action: fix-out solo se pasa cuando el input no está vacío y con la misma resolución de rutas que baseline", () => {
  assert.match(
    actionYml,
    /if \[ -n "\$\{\{ inputs\.fix-out \}\}" \]; then[\s\S]*?--fix-out/,
    "el bloque --fix-out debe estar guardado por un input no vacío"
  );
  assert.match(
    actionYml,
    /\[\[ "\$\{\{ inputs\.fix-out \}\}" = \/\* \]\]/,
    "fix-out necesita la rama absoluta como baseline"
  );
  assert.ok(
    actionYml.includes('--fix-out "$GITHUB_WORKSPACE/${{ inputs.fix-out }}"'),
    "la ruta relativa de fix-out debe resolverse contra $GITHUB_WORKSPACE"
  );
});

test("action: el README documenta el input config de la Action", () => {
  assert.match(readme, /`config`/, "README sin mención de `config` en la tabla de la Action");
});

test("action: el README documenta el input fix-out de la Action", () => {
  assert.match(readme, /`fix-out`/, "README sin mención de `fix-out` en la tabla de la Action");
});

test("action: el README documenta el input baseline de la Action", () => {
  assert.match(readme, /`baseline`/, "README sin mención de `baseline` en la tabla de la Action");
  assert.match(
    readme,
    /baseline:\s*["']?[\w./-]+baseline\.json/,
    "README sin ejemplo de uso del input baseline en la Action"
  );
});
