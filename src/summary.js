// supa-audit — resumen Markdown para GitHub Actions ($GITHUB_STEP_SUMMARY).
//
// Función pura: recibe el mismo snapshot/findings/fuzz que los otros
// renderers y devuelve Markdown sin colores ANSI, pensado para leerse
// en la pestaña Summary de un run de CI, no en terminal.

const SEV_ORDER = ["critical", "high", "medium", "low"];
const SEV_EMOJI = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵" };

function esc(s) {
  return String(s ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");
}

export function renderSummary(snapshot, findings, fuzz = null) {
  const actionable = findings.filter((f) => f.severity !== "info");
  const nTables = (snapshot.tables ?? []).length;
  const nPolicies = (snapshot.policies ?? []).length;
  const counts = {};
  for (const f of actionable) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

  const lines = [];
  lines.push("## 🔒 supa-audit — auditoría RLS de Supabase");
  lines.push("");
  lines.push(
    `Schema \`${snapshot.schema ?? "public"}\` · ${nTables} tabla(s) · ${nPolicies} política(s) · fuente: ${snapshot.source ?? "?"}`
  );
  lines.push("");

  if (!actionable.length) {
    lines.push("✅ **Limpio: 0 hallazgos accionables.**");
    lines.push("");
  } else {
    const worst = SEV_ORDER.find((s) => counts[s]);
    lines.push(
      `⚠️ **${actionable.length} hallazgo(s) accionable(s)** — el más grave: ${SEV_EMOJI[worst]} ${worst}.`
    );
    lines.push("");
    lines.push("| Severidad | Hallazgos |");
    lines.push("| --- | ---: |");
    for (const s of SEV_ORDER) {
      if (counts[s]) lines.push(`| ${SEV_EMOJI[s]} ${s} | ${counts[s]} |`);
    }
    lines.push("");

    // Solo lo que bloquea un merge: critical + high con su fix.
    const blocking = actionable.filter((f) =>
      ["critical", "high"].includes(f.severity)
    );
    if (blocking.length) {
      lines.push("### Hallazgos critical / high");
      lines.push("");
      lines.push("| Check | Sev | Tabla | Hallazgo | Fix |");
      lines.push("| --- | --- | --- | --- | --- |");
      for (const f of blocking) {
        lines.push(
          `| ${esc(f.checkId)} | ${SEV_EMOJI[f.severity]} ${f.severity} | ${esc(f.table ?? "—")} | ${esc(f.title)} | ${esc(f.fix ?? "—")} |`
        );
      }
      lines.push("");
    }
  }

  if (fuzz) {
    const leaks = fuzz.attempts.filter((a) => a.verdict === "LEAK");
    lines.push(
      `### Fuzz cross-tenant: ${fuzz.summary.attempts} intentos — ${fuzz.summary.leaks} fuga(s), ${fuzz.summary.blocked} bloqueado(s), ${fuzz.summary.unknown} sin decidir`
    );
    lines.push("");
    if (leaks.length) {
      lines.push("| Tabla | Operación | Razón |");
      lines.push("| --- | --- | --- |");
      for (const a of leaks) {
        lines.push(`| ${esc(a.table)} | ${a.op} | ${esc(a.reason)} |`);
      }
      lines.push("");
    } else {
      lines.push("Sin fugas en la simulación: todo intento quedó bloqueado.");
      lines.push("");
    }
  }

  lines.push(
    "_Generado por [supa-audit](https://github.com/carlosreyesafk/supa-audit): audita RLS antes de que lo haga un atacante._"
  );
  return lines.join("\n") + "\n";
}
