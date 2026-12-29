// supa-audit — export SARIF 2.1.0 para GitHub code scanning / VS Code.
//
// GitHub ingiere SARIF y muestra cada hallazgo en el Security tab con su
// severidad; VS Code (extensión SARIF Viewer) hace lo mismo en local.
// Los hallazgos no apuntan a un archivo: el artefacto es la tabla de
// Supabase (`supabase/<schema>/<tabla>`), porque el auditado es el schema,
// no el código. Los hallazgos "info" (patrón correcto) no son resultados:
// SARIF solo lleva lo accionable.

const LEVEL = { critical: "error", high: "error", medium: "warning", low: "note" };

export function renderSarif(snapshot, findings, version = "0.7.0") {
  const actionable = findings.filter((f) => f.severity !== "info");
  const schema = snapshot.schema ?? "public";

  const rules = [];
  const seen = new Set();
  for (const f of actionable) {
    if (seen.has(f.checkId)) continue;
    seen.add(f.checkId);
    rules.push({
      id: f.checkId,
      name: f.checkId,
      shortDescription: { text: f.title },
      fullDescription: { text: f.title },
      defaultConfiguration: { level: LEVEL[f.severity] ?? "warning" },
      properties: { severity: f.severity },
    });
  }

  const results = actionable.map((f) => ({
    ruleId: f.checkId,
    level: LEVEL[f.severity] ?? "warning",
    message: {
      text: f.fix ? `${f.detail}\nFix: ${f.fix}` : f.detail,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.table
              ? `supabase/${schema}/${f.table}`
              : `supabase/${schema}`,
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      ...(f.table ? { table: f.table } : {}),
    },
  }));

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "supa-audit",
              version,
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2
  );
}
