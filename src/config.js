// supa-audit — configuración tipo linter: qué checks corren y con qué severidad.
//
//   .supa-audit.json (commiteado en el repo del cliente):
//     { "exclude": ["RLS-018"],
//       "severity": { "RLS-012": "low", "RLS-019": "off" } }
//
//   CLI: --config <archivo> | --exclude RLS-001,RLS-018 | --only RLS-001,RLS-002
//
// Regla de hierro: una configuración inválida (JSON roto, check desconocido,
// severidad inválida) es exit 2, nunca un gate silenciosamente permisivo.
// Un typo en un ID ("RLS-018" vs "RLS-108") no puede apagar un check real
// sin que nadie se entere.
import { readFile } from "node:fs/promises";
import { CHECKS } from "./checks.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const KNOWN_IDS = new Set(CHECKS.map((c) => c.id));

function assertKnownIds(ids, where) {
  for (const id of ids) {
    if (!KNOWN_IDS.has(id)) {
      throw new Error(`Config inválida (${where}): check desconocido "${id}"`);
    }
  }
}

function assertIdList(value, where) {
  if (!Array.isArray(value) || value.some((v) => typeof v !== "string")) {
    throw new Error(`Config inválida (${where}): debe ser una lista de IDs`);
  }
  assertKnownIds(value, where);
  return [...value];
}

/** Lee y valida un archivo de configuración JSON. */
export async function loadConfig(path) {
  let raw;
  try {
    raw = await readFile(path, "utf8");
  } catch (err) {
    throw new Error(`No se pudo leer la configuración ${path}: ${err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Config inválida en ${path}: JSON roto (${err.message})`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Config inválida en ${path}: debe ser un objeto JSON`);
  }
  for (const key of Object.keys(parsed)) {
    if (!["exclude", "only", "severity"].includes(key)) {
      throw new Error(`Config inválida en ${path}: clave desconocida "${key}"`);
    }
  }
  const config = {};
  if (parsed.exclude !== undefined) config.exclude = assertIdList(parsed.exclude, "exclude");
  if (parsed.only !== undefined) config.only = assertIdList(parsed.only, "only");
  if (parsed.severity !== undefined) {
    if (parsed.severity === null || typeof parsed.severity !== "object" || Array.isArray(parsed.severity)) {
      throw new Error(`Config inválida (severity): debe ser un objeto check → severidad`);
    }
    assertKnownIds(Object.keys(parsed.severity), "severity");
    for (const [id, sev] of Object.entries(parsed.severity)) {
      if (sev !== "off" && !SEVERITIES.includes(sev)) {
        throw new Error(`Config inválida (severity): "${id}" → severidad inválida "${sev}"`);
      }
    }
    config.severity = { ...parsed.severity };
  }
  return config;
}

/** "RLS-001, RLS-018" → ["RLS-001", "RLS-018"] (lista vacía si no hay nada). */
export function parseIdList(str) {
  return str.split(",").map((s) => s.trim()).filter(Boolean);
}

/**
 * Fusiona archivo + flags CLI. Un flag no vacío gana sobre el archivo.
 * Los flags se validan igual que el archivo (un ID inventado = error).
 */
export async function resolveConfig({ configPath, exclude, only }) {
  const config = configPath ? await loadConfig(configPath) : {};
  if (exclude !== undefined) config.exclude = assertIdList(parseIdList(exclude), "--exclude");
  if (only !== undefined) config.only = assertIdList(parseIdList(only), "--only");
  return config;
}

/**
 * Aplica la configuración a una lista de checks (sin mutar el catálogo):
 * `only` restringe, `exclude` quita, `severity` cambia la severidad o
 * apaga el check ("off"). Devuelve checks nuevos, no el catálogo original.
 */
export function applyConfig(checks, config) {
  let out = [...checks];
  if (config.only?.length) {
    const only = new Set(config.only);
    out = out.filter((c) => only.has(c.id));
  }
  if (config.exclude?.length) {
    const excluded = new Set(config.exclude);
    out = out.filter((c) => !excluded.has(c.id));
  }
  if (config.severity) {
    out = out
      .map((c) =>
        config.severity[c.id] === undefined
          ? c
          : { ...c, severity: config.severity[c.id] }
      )
      .filter((c) => c.severity !== "off");
  }
  return out;
}
