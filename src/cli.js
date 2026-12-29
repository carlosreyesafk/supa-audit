#!/usr/bin/env node
// supa-audit — CLI: audita las políticas RLS de un proyecto Supabase.
//
//   supa-audit --conn "postgres://postgres:PASS@db.REF.supabase.co:5432/postgres"
//   supa-audit --fixture tests/fixtures/vulnerable.json
//   supa-audit --fixture f.json --format json --fail-on high
//
// Flags:
//   --conn <url>        connection string Postgres (Supabase: Settings → Database)
//   --schema <name>     schema a auditar (default: public)
//   --fixture <path>    snapshot JSON en vez de conexión en vivo (CI/demos)
//   --format text|json|sarif  salida (default: text)
//   --fail-on <sev>     exit 1 si hay hallazgos >= sev (critical|high|medium|low)
//   --fuzz             agrega el fuzz cross-tenant simulado al reporte
//   --pgtap <file>     escribe los tests pgTAP generados en <file>
//   --summary <file>   escribe el resumen Markdown (para $GITHUB_STEP_SUMMARY)
//   --snapshot-out <file> guarda el snapshot auditado (en vivo o fixture)
//                      para re-auditarlo luego sin credenciales: la captura
//                      se hace una vez contra la base real y el CI corre
//                      después solo con --fixture, sin secretos.
//   --baseline <file>   reporte JSON previo: el gate solo falla por hallazgos
//                      NUEVOS (la deuda vieja queda visible, no bloquea)
//   --baseline-out <file> guarda el reporte JSON actual como baseline futuro
//   --config <file>   .supa-audit.json: exclude/only/severity por check
//   --exclude <ids>   apaga checks (coma-separados); gana sobre --config
//   --only <ids>      corre solo estos checks; gana sobre --config
//   --fix-out <file>  escribe el SQL de remediación en <file> (propuesta
//                     para revisar: NUNCA modifica la base por sí solo)
//   --help
//
// Sin --conn ni --fixture, usa SUPA_AUDIT_DATABASE_URL del entorno
// (para CI: el secreto viaja por env, no por argv).

import { introspect, loadFixture } from "./introspect.js";
import { runChecks } from "./checks.js";
import { runFuzz } from "./fuzz.js";
import { renderPgTap } from "./pgtap.js";
import { renderText, renderJson, exceedsThreshold } from "./report.js";
import { renderSummary } from "./summary.js";
import { renderSarif } from "./sarif.js";
import { loadBaseline, classifyFindings, findingKey } from "./baseline.js";
import { resolveConfig, applyConfig } from "./config.js";
import { renderFixSql } from "./fix.js";
import { CHECKS } from "./checks.js";

function parseArgs(argv) {
  const args = { schema: "public", format: "text", failOn: "low" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") args.help = true;
    else if (a === "--conn") args.conn = argv[++i];
    else if (a === "--schema") args.schema = argv[++i];
    else if (a === "--fixture") args.fixture = argv[++i];
    else if (a === "--format") args.format = argv[++i];
    else if (a === "--fail-on") args.failOn = argv[++i];
    else if (a === "--fuzz") args.fuzz = true;
    else if (a === "--pgtap") args.pgtap = argv[++i];
    else if (a === "--summary") args.summary = argv[++i];
    else if (a === "--snapshot-out") args.snapshotOut = argv[++i];
    else if (a === "--baseline") args.baseline = argv[++i];
    else if (a === "--baseline-out") args.baselineOut = argv[++i];
    else if (a === "--config") args.config = argv[++i];
    else if (a === "--exclude") args.exclude = argv[++i];
    else if (a === "--only") args.only = argv[++i];
    else if (a === "--fix-out") args.fixOut = argv[++i];
    else {
      console.error(`Flag desconocido: ${a}`);
      process.exit(2);
    }
  }
  return args;
}

const HELP = `supa-audit — audita las políticas Row Level Security de tu Supabase

Uso:
  supa-audit --conn "<postgres-url>" [--schema public]
  supa-audit --fixture <snapshot.json>

Flags:
  --conn <url>       connection string (Supabase → Settings → Database)
  --schema <name>    schema a auditar (default: public)
  --fixture <path>   snapshot JSON en vez de conexión en vivo
  --format text|json|sarif salida (default: text; sarif para GitHub code scanning)
  --fail-on <sev>    exit 1 si hay hallazgos >= sev (default: low)
  --fuzz             agrega el fuzz cross-tenant simulado al reporte
  --pgtap <file>     escribe los tests pgTAP generados en <file>
  --summary <file>   escribe el resumen Markdown (para $GITHUB_STEP_SUMMARY)
  --snapshot-out <file> guarda el snapshot auditado para re-auditarlo
                     luego con --fixture, sin credenciales
  --baseline <file>    reporte JSON previo: el gate solo falla por hallazgos
                     NUEVOS; la deuda vieja queda visible pero no bloquea
  --baseline-out <file> guarda el reporte JSON actual como baseline futuro
  --config <file>    .supa-audit.json: exclude/only/severity por check
  --exclude <ids>    apaga checks (coma-separados); gana sobre --config
  --only <ids>       corre solo estos checks; gana sobre --config
  --fix-out <file>   escribe el SQL de remediación en <file> (propuesta
                     para revisar: nunca modifica la base por sí solo)
  --help

Sin --conn ni --fixture, usa SUPA_AUDIT_DATABASE_URL del entorno.

Ejemplos:
  supa-audit --conn "postgres://postgres:PASS@db.abc123.supabase.co:5432/postgres"
  supa-audit --fixture tests/fixtures/vulnerable.json --format json --fail-on high
  supa-audit --fixture snap.json --fuzz --pgtap supa-audit.pgtap.sql
`;

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(HELP);
    return;
  }
  if (!args.conn && !args.fixture) {
    args.conn = process.env.SUPA_AUDIT_DATABASE_URL ?? null;
  }
  if (!args.conn && !args.fixture) {
    console.error(
      "Falta --conn, --fixture o SUPA_AUDIT_DATABASE_URL. Ver supa-audit --help"
    );
    process.exit(2);
  }
  if (!["text", "json", "sarif"].includes(args.format)) {
    console.error(`--format inválido: ${args.format} (usa text|json|sarif)`);
    process.exit(2);
  }

  // Config inválida = exit 2 antes de tocar la base: un gate permisivo
  // por typo en un ID es peor que ningún gate.
  let checks = CHECKS;
  try {
    const config = await resolveConfig({
      configPath: args.config,
      exclude: args.exclude,
      only: args.only,
    });
    checks = applyConfig(CHECKS, config);
  } catch (err) {
    console.error(`Error de configuración: ${err.message}`);
    process.exit(2);
  }

  let snapshot;
  try {
    snapshot = args.fixture
      ? await loadFixture(args.fixture)
      : await introspect({ connectionString: args.conn, schema: args.schema });
  } catch (err) {
    console.error(`Error de introspección: ${err.message}`);
    process.exit(2);
  }

  if (args.snapshotOut) {
    const { writeFile } = await import("node:fs/promises");
    try {
      await writeFile(
        args.snapshotOut,
        JSON.stringify(snapshot, null, 2) + "\n",
        "utf8"
      );
      console.error(`Snapshot guardado en ${args.snapshotOut}`);
    } catch (err) {
      console.error(`Error guardando snapshot: ${err.message}`);
      process.exit(2);
    }
  }

  const findings = runChecks(snapshot, checks);
  const fuzz = args.fuzz || args.pgtap ? runFuzz(snapshot) : null;

  // Baseline: el gate solo considera hallazgos nuevos; la deuda vieja
  // sigue en el reporte, pero no bloquea. Baseline inválido = exit 2,
  // nunca un gate silenciosamente permisivo.
  let diff = null;
  if (args.baseline) {
    try {
      const baselineList = await loadBaseline(args.baseline);
      diff = classifyFindings(findings, baselineList);
      console.error(
        `Baseline: ${diff.known.length} conocido(s), ${diff.new.length} nuevo(s), ${diff.resolved} resuelto(s) de ${diff.total} hallazgo(s).`
      );
    } catch (err) {
      console.error(`Error de baseline: ${err.message}`);
      process.exit(2);
    }
  }

  if (args.pgtap) {
    const { writeFile } = await import("node:fs/promises");
    await writeFile(args.pgtap, renderPgTap(snapshot, fuzz) + "\n", "utf8");
    console.error(`pgTAP escrito en ${args.pgtap}`);
  }

  if (args.summary) {
    const { writeFile } = await import("node:fs/promises");
    await writeFile(args.summary, renderSummary(snapshot, findings, fuzz), "utf8");
    console.error(`Resumen escrito en ${args.summary}`);
  }

  if (args.baselineOut) {
    const { writeFile } = await import("node:fs/promises");
    try {
      // Reporte limpio (sin anotación de baseline): es el baseline futuro.
      await writeFile(args.baselineOut, renderJson(snapshot, findings, fuzz) + "\n", "utf8");
      console.error(`Baseline guardado en ${args.baselineOut}`);
    } catch (err) {
      console.error(`Error guardando baseline: ${err.message}`);
      process.exit(2);
    }
  }

  // El fix cubre los hallazgos del reporte (tras config; con baseline,
  // todos, no solo los nuevos: la deuda vieja también hay que pagarla).
  // Escribirlo no cambia el gate: el archivo es propuesta, no ejecución.
  if (args.fixOut) {
    const { writeFile } = await import("node:fs/promises");
    try {
      await writeFile(args.fixOut, renderFixSql(snapshot, findings), "utf8");
      console.error(`Fix SQL escrito en ${args.fixOut} (revísalo antes de aplicarlo)`);
    } catch (err) {
      console.error(`Error guardando fix SQL: ${err.message}`);
      process.exit(2);
    }
  }

  // En JSON, cada hallazgo lleva su estado frente al baseline para que el
  // consumidor de CI no tenga que recalcularlo. Texto y SARIF quedan intactos.
  const displayFindings =
    diff && args.format === "json"
      ? findings.map((f) => ({
          ...f,
          baseline: diff.known.some((k) => findingKey(k) === findingKey(f))
            ? "known"
            : f.severity === "info"
              ? "info"
              : "new",
        }))
      : findings;

  const out =
    args.format === "json"
      ? renderJson(snapshot, displayFindings, fuzz)
      : args.format === "sarif"
        ? renderSarif(snapshot, findings)
        : renderText(snapshot, findings, fuzz);
  console.log(out);

  // Con baseline, el gate solo mira hallazgos nuevos; sin baseline, todo.
  const gateFindings = diff ? diff.new : findings;
  process.exit(exceedsThreshold(gateFindings, args.failOn) ? 1 : 0);
}

main();
