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
//   --format text|json  salida (default: text)
//   --fail-on <sev>     exit 1 si hay hallazgos >= sev (critical|high|medium|low)
//   --help

import { introspect, loadFixture } from "./introspect.js";
import { runChecks } from "./checks.js";
import { renderText, renderJson, exceedsThreshold } from "./report.js";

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
  --format text|json salida (default: text)
  --fail-on <sev>    exit 1 si hay hallazgos >= sev (default: low)
  --help

Ejemplos:
  supa-audit --conn "postgres://postgres:PASS@db.abc123.supabase.co:5432/postgres"
  supa-audit --fixture tests/fixtures/vulnerable.json --format json --fail-on high
`;

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log(HELP);
    return;
  }
  if (!args.conn && !args.fixture) {
    console.error(
      "Falta --conn o --fixture. Ver supa-audit --help"
    );
    process.exit(2);
  }
  if (!["text", "json"].includes(args.format)) {
    console.error(`--format inválido: ${args.format} (usa text|json)`);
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

  const findings = runChecks(snapshot);
  const out =
    args.format === "json"
      ? renderJson(snapshot, findings)
      : renderText(snapshot, findings);
  console.log(out);

  process.exit(exceedsThreshold(findings, args.failOn) ? 1 : 0);
}

main();
