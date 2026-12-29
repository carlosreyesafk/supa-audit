# supa-audit

Audita las políticas **Row Level Security** de tu proyecto Supabase antes de que lo haga un atacante.

El ~70% de las bases de datos nuevas de Supabase las crean agentes de IA que no configuran RLS bien. `supa-audit` se conecta a tu Postgres, lee el schema real (`pg_class`, `pg_policies`, grants, funciones) y corre **27 checks automatizados**: RLS deshabilitado, `USING (true)`, `service_role` expuesto, políticas por operación, fugas cross-tenant y más. Reporte bonito en terminal o JSON para CI.

## Instalación

```bash
npm install
# o global: npm install -g supa-audit
```

## Uso

```bash
# Contra tu base en vivo (Supabase → Settings → Database → connection string)
supa-audit --conn "postgres://postgres:PASS@db.REF.supabase.co:5432/postgres"

# Otro schema
supa-audit --conn "$DATABASE_URL" --schema mi_esquema

# Con un snapshot guardado (CI, demos, sin credenciales)
supa-audit --fixture tests/fixtures/vulnerable.json

# Capturar una vez en vivo y auditar después sin credenciales
supa-audit --conn "$DATABASE_URL" --snapshot-out snap.json
supa-audit --fixture snap.json --format json --fail-on high

# JSON para CI + falla si hay hallazgos high o peores
supa-audit --fixture snap.json --format json --fail-on high

# Fuzz cross-tenant simulado + tests pgTAP para CI
supa-audit --fixture snap.json --fuzz --pgtap supa-audit.pgtap.sql

# SARIF para GitHub code scanning / VS Code (el gate sigue aplicando)
supa-audit --fixture snap.json --format sarif --fail-on high > supa-audit.sarif
```

Exit codes: `0` limpio · `1` hay hallazgos ≥ `--fail-on` (default: `low`) · `2` error de uso/conexión.

## Fuzz cross-tenant (`--fuzz`)

Simula lo que Postgres decidiría si otro tenant intenta leer o escribir filas
de una víctima, a partir de las expresiones de las políticas — sin tocar datos
ni necesitar credenciales. Por tabla × operación (`SELECT/INSERT/UPDATE/DELETE`):

| Veredicto | Significado |
|-----------|-------------|
| `LEAK` | El atacante pasa: sin RLS, `USING (true)`, sin `WITH CHECK`, o un filtro que no ata al dueño (ej. solo rol JWT). |
| `BLOCKED` | El atacante no pasa: RLS sin políticas, o política que ata al caller (`auth.uid() = user_id`). |
| `UNKNOWN` | No decidible estáticamente (ej. `tenant_id = 5`): confirmar en vivo o con pgTAP. |

Reglas de Postgres modeladas: las permisivas se combinan con OR (una abierta
basta para filtrar); en `UPDATE`, un `WITH CHECK` abierto deja que la fila
"escape" aunque el `USING` ate; sin `WITH CHECK`, `UPDATE` hereda el `USING`
(no es un falso positivo). Si el atacante tampoco tiene el grant, se reporta
como doble barrera sin ocultar que la política es el problema.

## Snapshot para CI sin credenciales (v0.5.0)

El problema: auditar en CI con `--conn` exige guardar la connection string
como secreto y re-consultar la base en cada run. Con `--snapshot-out`, la
captura se hace una sola vez (local o en un job con acceso a la base) y el
CI posterior corre solo con `--fixture snap.json`, sin secretos ni acceso
a la base. El snapshot guardado es el mismo formato que consumen los
checks, así que una re-auditoría del archivo da exactamente los mismos
hallazgos — cubierto por test de integración (`tests/snapshot.test.js`).

```bash
# 1. Captura (una vez, donde haya acceso a la base)
supa-audit --conn "$DATABASE_URL" --snapshot-out snap.json
# 2. CI / revisión posterior (sin credenciales, sin base)
supa-audit --fixture snap.json --format json --fail-on high
```

## Export SARIF (v0.6.0)

`--format sarif` emite SARIF 2.1.0: súbelo con `github/codeql-action/upload-sarif`
y cada hallazgo aparece en el Security tab del repo con su severidad
(critical/high → `error`, medium → `warning`, low → `note`). Como el auditado
es un schema y no un archivo, la ubicación de cada resultado es la tabla
(`supabase/<schema>/<tabla>`); el mensaje incluye el remedio. Los hallazgos
"info" (patrón correcto) no se exportan: SARIF lleva solo lo accionable.

```yaml
- run: node src/cli.js --fixture snap.json --format sarif --fail-on high > supa-audit.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: supa-audit.sarif
```

## Baseline: adopta el gate sin arreglar todo el primer día (v0.7.0)

El freno real de adopción de cualquier linter de seguridad: el primer run
encuentra 23 hallazgos y el equipo no puede arreglarlos todos antes de
activar el gate, así que nunca lo activa. Con baseline, el gate solo falla
por hallazgos **nuevos**. La deuda vieja sigue visible en cada reporte —
nada se esconde — pero no bloquea cada PR. Cuando arreglas algo, el próximo
reporte lo cuenta como resuelto.

```bash
# 1. Corre una vez y congela la deuda actual como baseline
supa-audit --fixture snap.json --format json --baseline-out baseline.json
# 2. A partir de ahí, el CI solo falla si aparece algo nuevo
supa-audit --fixture snap.json --format json --fail-on high --baseline baseline.json
```

En JSON, cada hallazgo lleva `"baseline": "known" | "new" | "info"`; en
stderr, el resumen `conocido(s) / nuevo(s) / resuelto(s)`. Un baseline
inexistente o inválido es exit 2 — nunca un pase silencioso. La identidad
de un hallazgo es check + tabla + detalle (el detalle incluye la política),
así que cambiar una política invalida su perdón y vuelve a auditarse.

## Configuración: qué checks corren y con qué severidad (v0.9.0)

Como cualquier linter, el gate se adapta al proyecto sin tocar el código:
commitea un `.supa-audit.json` en el repo y pásalo con `--config`, o usa
flags en el CLI (un flag no vacío gana sobre el archivo).

```json
{
  "exclude": ["RLS-018"],
  "only": ["RLS-001", "RLS-002"],
  "severity": { "RLS-012": "low", "RLS-019": "off" }
}
```

```bash
supa-audit --fixture snap.json --config .supa-audit.json --fail-on high
supa-audit --fixture snap.json --exclude RLS-018 --fail-on high
supa-audit --fixture snap.json --only RLS-001,RLS-002 --fail-on high
```

- `exclude`: apaga checks (ruido conocido que el equipo acepta explícitamente).
- `only`: corre solo esos checks (adopción gradual: primero los critical).
- `severity`: sube/baja la severidad de un check, o lo apaga con `"off"`.
  La severidad resultante es la que decide el gate y el SARIF.
- **Config inválida = exit 2, nunca un pase silencioso:** JSON roto, clave
  desconocida, ID de check inventado o severidad inválida fallan el run.
  Un typo no puede apagar un check real sin que nadie se entere.

## SQL de remediación: del hallazgo al fix sin tocar la base (v0.11.0)

Auditar sin un camino al arreglo deja el reporte cogiendo polvo. Con
`--fix-out`, supa-audit escribe un archivo `.sql` con la remediación de
cada hallazgo del reporte, en tres niveles — y nunca ejecuta nada por sí
solo (no existe `--apply` ni existirá: el que aplica eres tú, tras revisar).

```bash
supa-audit --fixture snap.json --fix-out fix.sql
# Revisa fix.sql, corre primero en staging dentro de BEGIN; ... COMMIT;
```

1. **Cambios directos:** remediación inequívoca derivada del snapshot —
   `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY` (con su aviso:
   tras el FORCE, las conexiones como owner también pasan por las
   políticas), `REVOKE` a `anon`, reconstrucción de políticas sin
   `service_role` (DROP + CREATE fiel, o solo DROP si era su único rol) y
   `GRANT` mínimo según los comandos de las políticas.
2. **Reemplazos propuestos (comentados):** para `USING (true)` / `WITH
   CHECK (true)` / escrituras sin `WITH CHECK`, un DROP + CREATE acotado
   a la columna dueño — solo si la tabla tiene una columna compatible con
   `auth.uid()` (`user_id`, `owner_id`…). `tenant_id` no cuenta: su scope
   es un claim del JWT, no el uid, así que sin columna uid no se inventa
   ninguna propuesta.
3. **Revisión manual (comentada):** todo lo demás, con su remedio sugerido
   como comentario. Ningún hallazgo accionable queda fuera del archivo en
   silencio: si una remediación directa no se pudo derivar (ej: RLS-024
   con políticas solo de `service_role`), baja a esta sección.

Los hallazgos `info` no aparecen: son patrones correctos, no hay nada que
arreglar. El gate no cambia por escribir el fix: el archivo es propuesta,
no ejecución. En la Action, el input `fix-out` escribe el mismo archivo en
el workspace (y queda como output `fix`).

## GitHub Action (v0.8.0)

Pon el gate en CI: cada PR se audita y el build falla si hay hallazgos
graves. El secreto viaja por variable de entorno — nunca aparece en el log
ni en los argumentos del proceso.

```yaml
# .github/workflows/supabase-security.yml
name: Supabase RLS audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: carlosreyesafk/supa-audit@v0.8.0
        with:
          database-url: ${{ secrets.DATABASE_URL }}  # o fixture, ver abajo
          fail-on: high
          fuzz: "true"
          # Adopta el gate sin arreglar todo el primer día: commitea una vez
          # el reporte como supa-audit-baseline.json y el CI solo fallará
          # por hallazgos nuevos (ver "Baseline" arriba).
          baseline: supa-audit-baseline.json
```

| Input | Default | Qué hace |
|-------|---------|----------|
| `database-url` | — | Connection string Postgres (secreto). Sin él, usa `fixture`. |
| `fixture` | — | Snapshot JSON (CI/demos sin credenciales; gana sobre `database-url`). |
| `schema` | `public` | Schema a auditar. |
| `fail-on` | `high` | Falla el build con hallazgos de esta severidad o peores. |
| `fuzz` | `true` | Incluye el fuzz cross-tenant en el reporte. |
| `pgtap` | — | Nombre de archivo donde escribir los tests pgTAP generados. |
| `baseline` | — | Reporte JSON previo: el gate solo falla por hallazgos nuevos. |
| `config` | — | Archivo `.supa-audit.json`: exclude/only/severity por check (v0.9.0). |
| `fix-out` | — | Archivo donde escribir el SQL de remediación generado (v0.11.0). |

Salidas: el reporte JSON queda en `supa-audit-report.json`, el resumen
Markdown en `supa-audit-summary.md`, y el resumen se publica en el
Summary del run aunque el gate falle (para ver el qué sin abrir logs).
Este mismo repo se audita a sí mismo con `.github/workflows/audit.yml`
sobre el fixture limpio.

## Tests pgTAP (`--pgtap <archivo>`)

Genera tests SQL que corren contra la base real, donde Postgres decide de
verdad: RLS habilitado + al menos una política por tabla, y un test de
aislamiento por tabla con columna dueño (el atacante autenticado no debe ver
filas de la víctima). Las tablas con `LEAK` en el fuzz salen marcadas como
"debe fallar hasta corregir la política".

```bash
# Reemplaza VICTIM_UUID y ATTACKER_UUID por ids reales de tus datos seed,
# luego corre contra tu base (requiere la extensión pgTAP):
psql "$DATABASE_URL" -f supa-audit.pgtap.sql
```

Solo genera tests de lectura: los de escritura mutarían datos y quedan para
el fuzz en vivo.

## Los 27 checks

| ID | Sev | Qué detecta |
|----|-----|-------------|
| RLS-001 | critical | Tabla sin RLS habilitado |
| RLS-002 | critical | Política permisiva con `USING (true)` en SELECT |
| RLS-003 | critical | Política permisiva con `USING (true)` en ALL |
| RLS-025 | critical | Política permisiva sin `USING` (Postgres lo evalúa como verdadero) |
| RLS-026 | critical | Política permisiva con `USING (true)` en UPDATE/DELETE |
| RLS-004 | high | `WITH CHECK (true)` en INSERT/UPDATE |
| RLS-005 | high | RLS activo pero cero políticas (niega todo) |
| RLS-006 | high | Rol `anon` con grants y sin RLS |
| RLS-007 | high | INSERT sin `WITH CHECK` |
| RLS-008 | high | UPDATE sin `WITH CHECK` (filas que "escapan") |
| RLS-009 | high | Política que no referencia al caller (`auth.uid()`…) |
| RLS-027 | high | `WITH CHECK` que no referencia al caller en INSERT/UPDATE |
| RLS-010 | medium | Política aplicada al rol `public` |
| RLS-011 | medium | Sin política de DELETE |
| RLS-012 | medium | Múltiples permisivas en el mismo comando (semántica OR) |
| RLS-013 | medium | Grant a un rol sin política que lo cubra |
| RLS-014 | medium | RLS no forzado (el owner bypasea) |
| RLS-015 | medium | Función `SECURITY DEFINER` sin `search_path` |
| RLS-016 | medium | Rol comparado parseando el JWT a mano |
| RLS-017 | low | Tabla sin primary key |
| RLS-018 | low | Nombre de template por defecto de Supabase sin revisar |
| RLS-019 | low | `USING` y `WITH CHECK` inconsistentes en UPDATE |
| RLS-020 | info | ✅ Política bien acotada (`auth.uid() = user_id`) |
| RLS-021 | high | Solo políticas RESTRICTIVE (sin ninguna permisiva, nadie pasa) |
| RLS-022 | low | Política para `service_role` (bypasea RLS: nunca aplica) |
| RLS-023 | medium | Sin política de SELECT (lecturas siempre denegadas) |
| RLS-024 | medium | Políticas sin grants a ningún rol de app (nadie llega a la tabla) |

## Demo

```bash
node src/cli.js --fixture tests/fixtures/vulnerable.json
```

El fixture simula un proyecto típico creado por IA: 5 tablas con 23 hallazgos (2 critical, 5 high, 14 medium, 2 low).

## Desarrollo

```bash
npm test   # 91 tests con node:test, sin dependencias
```

Arquitectura: `src/introspect.js` (lee Postgres vía `pg`, o fixture JSON) → `src/checks.js` (27 checks puros, testeables) → `src/config.js` (exclude/only/severity, validación estricta) → `src/fuzz.js` (fuzz cross-tenant simulado) → `src/pgtap.js` (export pgTAP) → `src/report.js` (texto/JSON) + `src/summary.js` (Markdown para GitHub Actions) + `src/sarif.js` (SARIF 2.1.0 para code scanning) + `src/baseline.js` (gate solo por hallazgos nuevos) + `src/fix.js` (SQL de remediación: directo, propuesto comentado o manual — nunca ejecuta nada) → `src/cli.js`. `src/index.js` expone la librería para usarla programáticamente o en CI.

## Roadmap

- [x] CLI: introspección de schema + 27 checks + reporte
- [x] Modo fuzz cross-tenant + export pgTAP para CI
- [x] GitHub Action (v0.4.0: gate en CI + resumen en el Summary del run)
- [x] Export de snapshot (v0.5.0: `--snapshot-out` para CI sin credenciales) + LICENSE MIT (el `files` de npm ya la listaba pero el archivo no existía)
- [x] Export SARIF (v0.6.0: `--format sarif` para GitHub code scanning / VS Code, ubicación por tabla, gate intacto)
- [x] Baseline (v0.7.0: `--baseline` / `--baseline-out`; el gate solo falla por hallazgos nuevos, deuda vieja visible sin bloquear, baseline roto = exit 2)
- [x] Configuración tipo linter (v0.9.0: `.supa-audit.json` + `--config` / `--exclude` / `--only`; severidad por check con `"off"`; config inválida = exit 2; input `config` en la Action)
- [x] Catálogo ampliado (v0.10.0: RLS-021 solo-restrictive, RLS-022 política para `service_role`, RLS-023 sin SELECT, RLS-024 políticas sin grants; el fixture vulnerable pasa de 22 a 23 hallazgos)
- [x] SQL de remediación (v0.11.0: `--fix-out` + input `fix-out` en la Action; cambios directos, reemplazos propuestos comentados solo con columna uid, resto en revisión manual; sin `--apply`: nunca modifica la base)
- [x] Check USING (true) en escritura (v0.13.0: RLS-026 critical — UPDATE/DELETE con `USING (true)` pasaban en silencio: RLS-002/003 solo miraban SELECT y ALL; en DELETE no hay WITH CHECK que frene el borrado total, y en UPDATE el WITH CHECK solo acota la versión nueva; propuesta en `--fix-out` acotada a la columna uid, con `WITH CHECK` explícito en UPDATE y sin inventar uno en DELETE)
- [x] Check sin USING (v0.12.0: RLS-025 critical — una política permisiva sin `USING` se evalúa como verdadera en Postgres y el catálogo la dejaba pasar en silencio aunque el fuzz ya la marcaba como fuga; propuesta en `--fix-out` acotada a la columna uid, con `WITH CHECK` explícito en ALL para no dejar el INSERT abierto)
- [x] Check WITH CHECK sin caller (v0.14.0: RLS-027 high — espejo de escritura de RLS-009: un `WITH CHECK` presente, no `true` y sin mencionar al caller pasaba en silencio; en INSERT permite crear filas a nombre de otro dueño y en UPDATE permite que la fila "escape" de su scope aunque el USING esté acotado; propuesta en `--fix-out` acotada a la columna uid respetando el USING existente)
- [ ] Dashboard + tier "Guard" (drift detection, auditorías programadas)
- [ ] Extensión VS Code

## Licencia

MIT
