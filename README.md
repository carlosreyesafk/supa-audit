# supa-audit

Audita las políticas **Row Level Security** de tu proyecto Supabase antes de que lo haga un atacante.

El ~70% de las bases de datos nuevas de Supabase las crean agentes de IA que no configuran RLS bien. `supa-audit` se conecta a tu Postgres, lee el schema real (`pg_class`, `pg_policies`, grants, funciones) y corre **20 checks automatizados**: RLS deshabilitado, `USING (true)`, `service_role` expuesto, políticas por operación, fugas cross-tenant y más. Reporte bonito en terminal o JSON para CI.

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

# JSON para CI + falla si hay hallazgos high o peores
supa-audit --fixture snap.json --format json --fail-on high
```

Exit codes: `0` limpio · `1` hay hallazgos ≥ `--fail-on` (default: `low`) · `2` error de uso/conexión.

## Los 20 checks

| ID | Sev | Qué detecta |
|----|-----|-------------|
| RLS-001 | critical | Tabla sin RLS habilitado |
| RLS-002 | critical | Política permisiva con `USING (true)` en SELECT |
| RLS-003 | critical | Política permisiva con `USING (true)` en ALL |
| RLS-004 | high | `WITH CHECK (true)` en INSERT/UPDATE |
| RLS-005 | high | RLS activo pero cero políticas (niega todo) |
| RLS-006 | high | Rol `anon` con grants y sin RLS |
| RLS-007 | high | INSERT sin `WITH CHECK` |
| RLS-008 | high | UPDATE sin `WITH CHECK` (filas que "escapan") |
| RLS-009 | high | Política que no referencia al caller (`auth.uid()`…) |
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

## Demo

```bash
node src/cli.js --fixture tests/fixtures/vulnerable.json
```

El fixture simula un proyecto típico creado por IA: 5 tablas con 22 hallazgos (2 critical, 5 high, 13 medium, 2 low).

## Desarrollo

```bash
npm test   # 21 tests con node:test, sin dependencias
```

Arquitectura: `src/introspect.js` (lee Postgres vía `pg`, o fixture JSON) → `src/checks.js` (20 checks puros, testeables) → `src/report.js` (texto/JSON) → `src/cli.js`. `src/index.js` expone la librería para usarla programáticamente o en CI.

## Roadmap

- [x] CLI: introspección de schema + 20 checks + reporte
- [ ] Modo fuzz cross-tenant + export pgTAP para CI
- [ ] GitHub Action
- [ ] Dashboard + tier "Guard" (drift detection, auditorías programadas)
- [ ] Extensión VS Code

## Licencia

MIT
