// supa-audit — introspección del schema y las políticas RLS vía Postgres directo.
// El driver `pg` se importa de forma perezosa: `node --test` y `--fixture`
// funcionan sin instalarlo.

const TABLES_SQL = `
  SELECT n.nspname AS "schema",
         c.relname AS name,
         c.relrowsecurity AS "rlsEnabled",
         c.relforcerowsecurity AS "rlsForced",
         pg_get_userbyid(c.relowner) AS owner,
         EXISTS (
           SELECT 1 FROM pg_constraint
           WHERE conrelid = c.oid AND contype = 'p'
         ) AS "hasPk"
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = $1
    AND c.relkind IN ('r', 'p')
    AND NOT c.relispartition
  ORDER BY c.relname
`;

const POLICIES_SQL = `
  SELECT schemaname AS "schema",
         tablename AS "table",
         policyname AS name,
         permissive,
         roles,
         cmd,
         qual,
         with_check AS "withCheck"
  FROM pg_policies
  WHERE schemaname = $1
  ORDER BY tablename, policyname
`;

const GRANTS_SQL = `
  SELECT table_schema AS "schema",
         table_name AS "table",
         grantee,
         privilege_type AS privilege
  FROM information_schema.role_table_grants
  WHERE table_schema = $1
    AND grantee IN ('anon', 'authenticated', 'public', 'service_role')
  ORDER BY table_name, grantee, privilege_type
`;

const FUNCTIONS_SQL = `
  SELECT n.nspname AS "schema",
         p.proname AS name,
         p.prosecdef AS "securityDefiner",
         pg_get_userbyid(p.proowner) AS owner,
         COALESCE(array_to_string(p.proconfig, ','), '') ILIKE '%search_path%' AS "hasSearchPath"
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = $1
    AND p.prosecdef
  ORDER BY p.proname
`;

const COLUMNS_SQL = `
  SELECT table_schema AS "schema",
         table_name AS "table",
         column_name AS column,
         data_type AS "dataType"
  FROM information_schema.columns
  WHERE table_schema = $1
  ORDER BY table_name, ordinal_position
`;

/**
 * Conecta a la base (connection string de Supabase: Settings → Database)
 * y devuelve el snapshot que consumen los checks.
 */
export async function introspect({ connectionString, schema = "public" }) {
  let Client;
  try {
    ({ Client } = await import("pg"));
  } catch {
    throw new Error(
      'Falta la dependencia "pg". Instálala con: npm install'
    );
  }
  const client = new Client({
    connectionString,
    ssl: { rejectUnauthorized: false },
  });
  await client.connect();
  try {
    const [tables, policies, grants, functions, columns] = await Promise.all([
      client.query(TABLES_SQL, [schema]),
      client.query(POLICIES_SQL, [schema]),
      client.query(GRANTS_SQL, [schema]),
      client.query(FUNCTIONS_SQL, [schema]),
      client.query(COLUMNS_SQL, [schema]),
    ]);
    return {
      schema,
      generatedAt: new Date().toISOString(),
      source: "live",
      tables: tables.rows,
      policies: policies.rows,
      grants: grants.rows,
      functions: functions.rows,
      columns: columns.rows,
    };
  } finally {
    await client.end();
  }
}

/** Carga un snapshot guardado (para CI, demos y tests). */
export async function loadFixture(path) {
  const { readFile } = await import("node:fs/promises");
  const raw = await readFile(path, "utf8");
  const snap = JSON.parse(raw);
  return { ...snap, source: snap.source ?? "fixture" };
}
