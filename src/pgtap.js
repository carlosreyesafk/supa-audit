// supa-audit — export pgTAP: convierte el snapshot + el fuzz en tests SQL
// que corren en CI contra la base real (donde la simulación estática ya no
// alcanza: aquí Postgres decide de verdad).
//
// Genera SOLO tests de lectura (SELECT) + estructura (RLS, políticas):
// los tests de escritura mutarían datos y quedan para el fuzz en vivo.
// Cada test de aislamiento usa dos UUIDs de ejemplo (VICTIM_UUID y
// ATTACKER_UUID): hay que reemplazarlos por ids reales de datos seed antes
// de correr — el archivo lo dice en su cabecera, no esconde el placeholder.

import { detectOwnerColumn } from "./fuzz.js";

const ql = (s) => `'${String(s).replace(/'/g, "''")}'`;
const qi = (s) => `"${String(s).replace(/"/g, '""')}"`;

/**
 * Genera el archivo pgTAP completo. `fuzz` es opcional: sin él, se
 * generan los tests de estructura + aislamiento para toda tabla con
 * columna dueño; con él, los tests de tablas con LEAK salen marcados
 * como "se espera que FALLEN hasta corregir la fuga".
 */
export function renderPgTap(snapshot, fuzz = null) {
  const schema = snapshot.schema ?? "public";
  const lines = [];
  const tests = [];
  const add = (sql) => {
    tests.push(sql);
    lines.push(sql);
  };

  lines.push(`-- ============================================================`);
  lines.push(`-- supa-audit 0.3.0 — tests pgTAP generados automáticamente`);
  lines.push(`-- Schema auditado: ${schema} · fuente: ${snapshot.source ?? "?"} · generado: ${new Date().toISOString()}`);
  lines.push(`--`);
  lines.push(`-- Cómo correr (requiere la extensión pgTAP y los roles de Supabase):`);
  lines.push(`--   psql "$DATABASE_URL" -f supa-audit.pgtap.sql`);
  lines.push(`--`);
  lines.push(`-- ANTES DE CORRER: reemplaza VICTIM_UUID y ATTACKER_UUID por ids`);
  lines.push(`-- reales de tus datos seed (dos usuarios distintos del mismo tenant`);
  lines.push(`-- o de tenants distintos). Sin ese reemplazo, los tests de`);
  lines.push(`-- aislamiento comparan contra filas que no existen.`);
  lines.push(`-- Corre como owner/superusuario: los tests cambian de rol con`);
  lines.push(`-- SET LOCAL ROLE authenticated para probar lo que ve un usuario real.`);
  lines.push(`-- ============================================================`);
  lines.push(``);
  lines.push(`BEGIN;`);
  lines.push(`CREATE EXTENSION IF NOT EXISTS pgtap;`);
  lines.push(`__PLAN__`);
  lines.push(``);

  const tables = snapshot.tables ?? [];
  const policies = snapshot.policies ?? [];

  lines.push(`-- ── 1. RLS habilitado y políticas presentes ────────────────`);
  for (const t of tables) {
    add(
      `SELECT ok((SELECT c.relrowsecurity FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = ${ql(schema)} AND c.relname = ${ql(t.name)}), ${ql(`RLS enabled on ${schema}.${t.name}`)});`
    );
    const n = policies.filter((p) => p.table === t.name).length;
    add(
      `SELECT cmp_ok((SELECT count(*) FROM pg_policies WHERE schemaname = ${ql(schema)} AND tablename = ${ql(t.name)}), '>=', 1, ${ql(`${schema}.${t.name} has at least one policy (found ${n})`)});`
    );
  }
  lines.push(``);

  lines.push(`-- ── 2. Aislamiento cross-tenant (SELECT) ──────────────────`);
  lines.push(`-- Un atacante autenticado NO debe ver filas de otra víctima.`);
  lines.push(`-- Estos tests usan la columna dueño detectada por supa-audit.`);
  const fuzzByTable = new Map();
  if (fuzz) {
    for (const a of fuzz.attempts ?? []) {
      if (a.op === "SELECT") fuzzByTable.set(a.table, a);
    }
  }
  let isolationCount = 0;
  for (const t of tables) {
    const ownerCol = fuzz
      ? (fuzz.attempts ?? []).find((a) => a.table === t.name)?.ownerColumn ?? null
      : detectOwnerColumn(snapshot, t.name);
    if (!ownerCol) continue;
    const attempt = fuzzByTable.get(t.name);
    const leak = attempt?.verdict === "LEAK";
    lines.push(
      `-- ${schema}.${t.name} (dueño: ${ownerCol})${leak ? ` — FUZZ: LEAK vía ${attempt.policy ?? "?"}; este test DEBE FALLAR hasta corregir la política` : ""}`
    );
    lines.push(`SET LOCAL ROLE authenticated;`);
    lines.push(
      `SELECT set_config('request.jwt.claim.sub', 'ATTACKER_UUID', true);`
    );
    add(
      `SELECT is((SELECT count(*) FROM ${qi(schema)}.${qi(t.name)} WHERE ${qi(ownerCol)} = 'VICTIM_UUID'), 0, ${ql(`attacker cannot SELECT victim rows in ${schema}.${t.name}`)});`
    );
    lines.push(`RESET ROLE;`);
    lines.push(``);
    isolationCount++;
  }
  if (!isolationCount) {
    lines.push(`-- (sin tablas con columna dueño detectable: no hay tests de aislamiento)`);
    lines.push(``);
  }

  lines.push(`SELECT * FROM finish();`);
  lines.push(`ROLLBACK;`);

  const sql = lines.join("\n").replace("__PLAN__", `SELECT plan(${tests.length});`);
  return sql;
}

/** Cuenta los tests de un SQL pgTAP generado (ok/is/cmp_ok). */
export function countPgTapTests(sql) {
  const m = sql.match(/^SELECT (ok|is|cmp_ok)\(/gm);
  return m ? m.length : 0;
}
