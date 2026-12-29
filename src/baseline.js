// supa-audit — baseline: adopta el gate de CI sin arreglar todo el primer día.
//
// Flujo real: corres la auditoría una vez, guardas el reporte como baseline
// (--baseline-out), y a partir de ahí el gate (--fail-on) solo falla por
// hallazgos NUEVOS. La deuda vieja queda visible en el reporte, pero no
// bloquea cada PR; lo que sí bloquea es empeorar. Cuando arreglas algo, ese
// hallazgo desaparece del próximo reporte y cuenta como "resuelto".
//
// Identidad de un hallazgo: checkId + tabla + detalle. El detalle incluye el
// nombre de la política, así que dos políticas distintas con el mismo check
// no se confunden; y si cambias la política, el detalle cambia y el hallazgo
// vuelve a contar como nuevo (comportamiento deseado: re-auditar, no heredar
// un perdón viejo).

import { readFile } from "node:fs/promises";

export function findingKey(f) {
  return `${f.checkId ?? "?"}|${f.table ?? ""}|${f.detail ?? ""}`;
}

/** Valida un baseline parseado y devuelve su lista de hallazgos. Acepta:
//  - un reporte JSON completo de supa-audit ({ findings: [...] })
//  - un objeto { baseline: [...] }
//  - un arreglo plano de hallazgos */
export function parseBaseline(data) {
  const list = Array.isArray(data)
    ? data
    : (data?.findings ?? data?.baseline ?? null);
  if (!Array.isArray(list)) {
    throw new Error(
      "el baseline no contiene hallazgos: esperaba un reporte JSON de supa-audit con 'findings', un objeto con 'baseline', o un arreglo"
    );
  }
  for (const f of list) {
    if (!f || typeof f.checkId !== "string") {
      throw new Error("entrada de baseline sin checkId (no es un reporte de supa-audit)");
    }
  }
  return list;
}

export async function loadBaseline(path) {
  let raw;
  try {
    raw = await readFile(path, "utf8");
  } catch {
    throw new Error(`no se pudo leer el baseline: ${path}`);
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error(`baseline no es JSON válido: ${path}`);
  }
  return parseBaseline(data);
}

const isActionable = (f) => f.severity !== "info";

/** Clasifica los hallazgos actuales contra un baseline.
//  Devuelve { known, new, resolved, total } sobre hallazgos accionables:
//  los "info" (patrones correctos) nunca cuentan ni como nuevos ni como resueltos. */
export function classifyFindings(findings, baselineList) {
  const baselineKeys = new Set(
    baselineList.filter(isActionable).map(findingKey)
  );
  const actionable = findings.filter(isActionable);
  const currentKeys = new Set(actionable.map(findingKey));
  const known = actionable.filter((f) => baselineKeys.has(findingKey(f)));
  const fresh = actionable.filter((f) => !baselineKeys.has(findingKey(f)));
  const resolved = [...baselineKeys].filter((k) => !currentKeys.has(k)).length;
  return { known, new: fresh, resolved, total: actionable.length };
}
