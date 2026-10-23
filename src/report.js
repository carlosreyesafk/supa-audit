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

export function renderText(snapshot, findings) {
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
  lines.push("");
  return lines.join("\n");
}

export function renderJson(snapshot, findings) {
  return JSON.stringify(
    {
      tool: "supa-audit",
      version: "0.2.0",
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
