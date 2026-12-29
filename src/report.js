// supa-audit — reportes: texto coloreado para terminal y JSON para CI.

const C = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  brightRed: "\x1b[91m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  green: "\x1b[32m",
};

const SEV_STYLE = {
  critical: { color: C.brightRed, label: "CRITICAL" },
  high: { color: C.red, label: "HIGH    " },
  medium: { color: C.yellow, label: "MEDIUM  " },
  low: { color: C.blue, label: "LOW     " },
  info: { color: C.green, label: "OK      " },
};

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function badge(sev) {
  const s = SEV_STYLE[sev] ?? SEV_STYLE.info;
  return `${s.color}[${s.label}]${C.reset}`;
}

export function renderText(snapshot, findings, fuzz = null) {
  const lines = [];
  const actionable = findings.filter((f) => f.severity !== "info");
  const nTables = (snapshot.tables ?? []).length;
  const nPolicies = (snapshot.policies ?? []).length;

  lines.push("");
  lines.push(
    `${C.bold}supa-audit${C.reset} ${C.dim}— auditoría RLS de Supabase${C.reset}`
  );
  lines.push(
    `${C.dim}schema: ${snapshot.schema ?? "public"} · ${nTables} tablas · ${nPolicies} políticas · fuente: ${snapshot.source ?? "?"}${C.reset}`
  );
  lines.push("");

  if (!actionable.length) {
    lines.push(
      `${C.green}${C.bold}✓ Limpio: 0 hallazgos accionables.${C.reset}`
    );
  } else {
    for (const f of actionable) {
      lines.push(
        `${badge(f.severity)} ${C.bold}${f.checkId}${C.reset} ${f.title}` +
          (f.table ? ` ${C.cyan}→ ${f.table}${C.reset}` : "")
      );
      lines.push(`           ${f.detail}`);
      if (f.fix) lines.push(`           ${C.dim}fix: ${f.fix}${C.reset}`);
      lines.push("");
    }
  }

  const counts = {};
  for (const f of actionable)
    counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  const summary = ["critical", "high", "medium", "low"]
    .filter((s) => counts[s])
    .map((s) => `${counts[s]} ${s}`)
    .join(" · ");
  lines.push(
    `${C.bold}Resumen:${C.reset} ${actionable.length} hallazgo(s)` +
      (summary ? ` (${summary})` : "") +
      ` en ${nTables} tabla(s).`
  );

  const positives = findings.filter((f) => f.severity === "info");
  if (positives.length)
    lines.push(
      `${C.dim}${positives.length} política(s) con patrón correcto (auth.uid()).${C.reset}`
    );

  if (fuzz) {
    const VERDICT_STYLE = {
      LEAK: `${C.brightRed}LEAK   ${C.reset}`,
      BLOCKED: `${C.green}BLOCKED${C.reset}`,
      UNKNOWN: `${C.yellow}UNKNOWN${C.reset}`,
    };
    lines.push("");
    lines.push(
      `${C.bold}Fuzz cross-tenant (simulación estática):${C.reset} ${fuzz.summary.attempts} intentos — ${fuzz.summary.leaks} fuga(s), ${fuzz.summary.blocked} bloqueado(s), ${fuzz.summary.unknown} sin decidir.`
    );
    lines.push(
      `${C.dim}El atacante es otro tenant: intenta leer/escribir filas de una víctima. UNKNOWN = confirmar en vivo o con pgTAP.${C.reset}`
    );
    for (const a of fuzz.attempts.filter((x) => x.verdict !== "BLOCKED")) {
      lines.push(
        `  ${VERDICT_STYLE[a.verdict]} ${a.table} ${a.op} — ${a.reason}` +
          (a.grantGate.startsWith("no-grant") ? ` ${C.dim}[${a.grantGate}]${C.reset}` : "")
      );
    }
    if (!fuzz.attempts.some((x) => x.verdict !== "BLOCKED"))
      lines.push(`  ${C.green}Sin fugas ni casos sin decidir: todo intento simulado quedó bloqueado.${C.reset}`);
  }
  lines.push("");
  return lines.join("\n");
}

export function renderJson(snapshot, findings, fuzz = null) {
  return JSON.stringify(
    {
      tool: "supa-audit",
      version: "0.14.0",
      generatedAt: new Date().toISOString(),
      schema: snapshot.schema ?? "public",
      source: snapshot.source ?? "?",
      summary: {
        tables: (snapshot.tables ?? []).length,
        policies: (snapshot.policies ?? []).length,
        findings: findings.filter((f) => f.severity !== "info").length,
        bySeverity: ["critical", "high", "medium", "low"].reduce(
          (acc, s) => ({
            ...acc,
            [s]: findings.filter((f) => f.severity === s).length,
          }),
          {}
        ),
      },
      findings,
      ...(fuzz ? { fuzz: { summary: fuzz.summary, attempts: fuzz.attempts } } : {}),
    },
    null,
    2
  );
}

/** true si hay algún hallazgo con severidad >= failOn (para exit codes en CI). */
export function exceedsThreshold(findings, failOn = "low") {
  const rank = SEV_RANK[failOn] ?? 1;
  return findings.some(
    (f) => f.severity !== "info" && (SEV_RANK[f.severity] ?? 0) >= rank
  );
}
