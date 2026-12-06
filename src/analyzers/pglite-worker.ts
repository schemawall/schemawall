import { PGlite } from "@electric-sql/pglite";
import { parentPort, workerData } from "node:worker_threads";
import type { Finding, SqlMigrationFile } from "../types.js";

const USER_A_UUID = "11111111-1111-1111-1111-111111111111";
const USER_B_UUID = "22222222-2222-2222-2222-222222222222";

const OWNER_COLUMN_NAMES = new Set([
  "user_id",
  "owner_id",
  "author_id",
  "account_id",
  "member_id",
  "profile_id",
  "creator_id",
  "org_id",
  "tenant_id",
]);

const SENSITIVE_NAME_RE =
  /(?:email|phone|mobile|token|secret|api_?key|password|passwd|hash|address|ssn|stripe|invoice|payment|billing|message|note|private|credential|session|audit|order|salary|payout|webhook)/i;

class ProbeRollbackSentinel extends Error {
  constructor() {
    super("SchemaWall rollback sentinel");
  }
}

interface TableInfo {
  table_name: string;
  rls_enabled: boolean;
  anon_select: boolean;
}

interface ColumnInfo {
  column_name: string;
  data_type: string;
  udt_name: string;
  is_nullable: "YES" | "NO";
  column_default: string | null;
  is_identity: "YES" | "NO";
  is_generated: string;
  character_maximum_length: number | null;
}

interface EnumInfo {
  udt_name: string;
  first_label: string;
}

interface ForeignKeyInfo {
  table_name: string;
  column_name: string;
  ref_schema: string;
  ref_table: string;
  ref_column: string;
}

export interface SnapshotWorkerInput {
  mode: "snapshot";
}

export interface AnalyzeWorkerInput {
  mode: "analyze";
  migrations: SqlMigrationFile[];
  bootstrapSnapshot?: Uint8Array | null;
  captureBootstrapSnapshot?: boolean;
  changedTables?: string[];
  allowedPublicTables?: string[];
}

export type WorkerInput = SnapshotWorkerInput | AnalyzeWorkerInput;

export interface AnalyzeWorkerOutput {
  findings: Finding[];
  verifiedTables: string[];
  skippedExtensions: string[];
  engineWarnings: string[];
  bootstrapSnapshot?: Uint8Array;
}

const SUPABASE_BOOTSTRAP_SQL = `
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    CREATE ROLE anon NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    CREATE ROLE authenticated NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    CREATE ROLE service_role NOLOGIN BYPASSRLS;
  END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS extensions;
CREATE SCHEMA IF NOT EXISTS storage;
CREATE SCHEMA IF NOT EXISTS realtime;
CREATE SCHEMA IF NOT EXISTS vault;

CREATE OR REPLACE FUNCTION extensions.uuid_generate_v4()
RETURNS uuid LANGUAGE sql VOLATILE AS $$ SELECT gen_random_uuid(); $$;

CREATE OR REPLACE FUNCTION public.uuid_generate_v4()
RETURNS uuid LANGUAGE sql VOLATILE AS $$ SELECT gen_random_uuid(); $$;

CREATE TABLE IF NOT EXISTS auth.users (
  id uuid PRIMARY KEY,
  email text,
  raw_user_meta_data jsonb DEFAULT '{}'::jsonb,
  created_at timestamptz DEFAULT now()
);

INSERT INTO auth.users (id, email)
VALUES
  ('${USER_A_UUID}', 'user-a@schemawall.local'),
  ('${USER_B_UUID}', 'user-b@schemawall.local')
ON CONFLICT (id) DO NOTHING;

CREATE OR REPLACE FUNCTION auth.uid()
RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::json->>'sub',
    NULLIF(current_setting('request.jwt.claim.sub', true), '')
  )::uuid;
$$;

CREATE OR REPLACE FUNCTION auth.role()
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::json->>'role',
    NULLIF(current_setting('request.jwt.claim.role', true), ''),
    current_user
  );
$$;

CREATE OR REPLACE FUNCTION auth.jwt()
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::jsonb,
    '{}'::jsonb
  );
$$;

CREATE OR REPLACE FUNCTION auth.email()
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::json->>'email',
    NULLIF(current_setting('request.jwt.claim.email', true), '')
  );
$$;

CREATE TABLE IF NOT EXISTS storage.buckets (
  id text PRIMARY KEY,
  name text NOT NULL,
  public boolean DEFAULT false,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS storage.objects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_id text REFERENCES storage.buckets(id),
  name text,
  owner uuid,
  owner_id text,
  created_at timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now(),
  metadata jsonb DEFAULT '{}'::jsonb
);

ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION storage.foldername(name text)
RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
  SELECT string_to_array(regexp_replace(COALESCE(name, ''), '/[^/]*$', ''), '/');
$$;

GRANT USAGE ON SCHEMA public, auth, extensions, storage, realtime, vault TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION auth.uid(), auth.role(), auth.jwt(), auth.email() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION extensions.uuid_generate_v4(), public.uuid_generate_v4() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION storage.foldername(text) TO anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.buckets, storage.objects TO anon, authenticated, service_role;

ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO anon, authenticated;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO anon, authenticated;
`;

function quoteIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

function quoteLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function hasDangerousSql(sql: string): string | null {
  const clean = sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--.*$/gm, " ");
  if (/\bCOPY\b[\s\S]*?\bPROGRAM\b/i.test(clean)) {
    return "COPY ... PROGRAM is forbidden inside ephemeral migration sandboxes.";
  }
  if (/\blo_(?:import|export)\s*\(/i.test(clean)) {
    return "Large-object filesystem call (lo_import / lo_export) is forbidden.";
  }
  return null;
}

function sanitizeMigrationSql(sql: string): { preparedSql: string; skippedExtensions: string[] } {
  const skippedExtensions: string[] = [];
  const preparedSql = sql
    .split(/\r?\n/)
    .map((line) => {
      const extMatch = /^\s*CREATE\s+EXTENSION\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_-]+))/i.exec(
        line,
      );
      if (extMatch) {
        const extName = (extMatch[1] ?? extMatch[2] ?? "").trim();
        if (extName) skippedExtensions.push(extName);
        return `-- [schemawall-skipped] ${line}`;
      }
      if (
        /^\s*DROP\s+EXTENSION\b/i.test(line) ||
        /^\s*COMMENT\s+ON\s+EXTENSION\b/i.test(line) ||
        /^\s*ALTER\s+PUBLICATION\s+supabase_realtime\b/i.test(line) ||
        /^\s*SELECT\s+cron\.schedule\s*\(/i.test(line) ||
        /^\s*SELECT\s+net\.http_post\s*\(/i.test(line)
      ) {
        return `-- [schemawall-skipped] ${line}`;
      }
      return line;
    })
    .join("\n")
    .replace(/\bCREATE\s+(UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/gi, (_, unique) =>
      unique ? "CREATE UNIQUE INDEX" : "CREATE INDEX",
    );

  return { preparedSql, skippedExtensions };
}

function formatSeededValueSql(value: unknown, col: ColumnInfo): string {
  if (value === null || value === undefined) return "NULL";
  const dataType = col.data_type.toLowerCase();
  const udt = col.udt_name.toLowerCase();

  if (typeof value === "number" || typeof value === "bigint") return String(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (value instanceof Date) return `${quoteLiteral(value.toISOString())}::timestamptz`;
  if (typeof value === "object") return `${quoteLiteral(JSON.stringify(value))}::jsonb`;
  const str = String(value);
  if (udt === "uuid" || dataType === "uuid") return `${quoteLiteral(str)}::uuid`;
  return quoteLiteral(str);
}

function buildDummyValueSql(
  col: ColumnInfo,
  enumDefaults: Map<string, string>,
  fkTargets: Map<string, ForeignKeyInfo>,
  seededRows: Map<string, Record<string, unknown>>,
): string {
  const nameLower = col.column_name.toLowerCase();
  const dataType = col.data_type.toLowerCase();
  const udt = col.udt_name.toLowerCase();

  const fk = fkTargets.get(col.column_name);
  if (fk) {
    if (fk.ref_schema === "auth" && fk.ref_table === "users" && fk.ref_column === "id") {
      return udt === "uuid" || dataType === "uuid" ? `'${USER_A_UUID}'::uuid` : `'${USER_A_UUID}'`;
    }
    if (fk.ref_schema === "public") {
      const parentRow = seededRows.get(fk.ref_table);
      if (parentRow && fk.ref_column in parentRow) {
        return formatSeededValueSql(parentRow[fk.ref_column], col);
      }
    }
  }

  if (OWNER_COLUMN_NAMES.has(nameLower)) {
    return udt === "uuid" || dataType === "uuid" ? `'${USER_A_UUID}'::uuid` : `'${USER_A_UUID}'`;
  }

  if (dataType === "user-defined") {
    const firstLabel = enumDefaults.get(udt) ?? enumDefaults.get(col.udt_name);
    if (firstLabel !== undefined) {
      return `${quoteLiteral(firstLabel)}::${quoteIdent(col.udt_name)}`;
    }
  }

  if (udt === "uuid" || dataType === "uuid") return `'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'::uuid`;
  if (dataType === "boolean" || udt === "bool") return "false";
  if (
    dataType === "integer" ||
    dataType === "bigint" ||
    dataType === "smallint" ||
    dataType === "numeric" ||
    dataType === "double precision" ||
    dataType === "real" ||
    udt.startsWith("int")
  ) {
    return "1";
  }
  if (dataType.includes("timestamp") || dataType === "date") return "now()";
  if (dataType === "jsonb") return `'{}'::jsonb`;
  if (dataType === "json") return `'{}'::json`;
  if (dataType === "array" || udt.startsWith("_")) return `'{}'`;

  const baseText = "schemawall_a";
  if (col.character_maximum_length !== null && col.character_maximum_length > 0) {
    return quoteLiteral(baseText.slice(0, col.character_maximum_length));
  }
  return quoteLiteral(baseText);
}

function topoSortTables(tables: TableInfo[], fks: ForeignKeyInfo[]): TableInfo[] {
  const byName = new Map(tables.map((t) => [t.table_name, t]));
  const deps = new Map<string, Set<string>>();
  for (const t of tables) deps.set(t.table_name, new Set());
  for (const fk of fks) {
    if (
      fk.ref_schema === "public" &&
      fk.ref_table !== fk.table_name &&
      byName.has(fk.table_name) &&
      byName.has(fk.ref_table)
    ) {
      deps.get(fk.table_name)?.add(fk.ref_table);
    }
  }

  const visited = new Set<string>();
  const visiting = new Set<string>();
  const ordered: TableInfo[] = [];

  function visit(name: string): void {
    if (visited.has(name) || visiting.has(name)) return;
    visiting.add(name);
    for (const parent of deps.get(name) ?? []) visit(parent);
    visiting.delete(name);
    visited.add(name);
    const tbl = byName.get(name);
    if (tbl) ordered.push(tbl);
  }

  for (const t of tables) visit(t.table_name);
  return ordered;
}

function isSensitiveTable(
  tableName: string,
  columns: ColumnInfo[],
  tableFks: Map<string, ForeignKeyInfo>,
): boolean {
  if (SENSITIVE_NAME_RE.test(tableName)) return true;
  for (const col of columns) {
    const colLower = col.column_name.toLowerCase();
    if (OWNER_COLUMN_NAMES.has(colLower) || SENSITIVE_NAME_RE.test(colLower)) return true;
    const fk = tableFks.get(col.column_name);
    if (fk && fk.ref_schema === "auth" && fk.ref_table === "users") return true;
  }
  return false;
}

async function createBootstrapSnapshot(): Promise<Uint8Array> {
  const db = new PGlite();
  try {
    await db.exec(SUPABASE_BOOTSTRAP_SQL);
    const blob = await db.dumpDataDir("gzip");
    return new Uint8Array(await blob.arrayBuffer());
  } finally {
    await db.close();
  }
}

async function runCoreAnalysisInWorker(input: AnalyzeWorkerInput): Promise<AnalyzeWorkerOutput> {
  if (input.migrations.length === 0) {
    return { findings: [], verifiedTables: [], skippedExtensions: [], engineWarnings: [] };
  }

  const ordered = [...input.migrations].sort((a, b) => a.filename.localeCompare(b.filename));
  const findings: Finding[] = [];
  const verifiedTables: string[] = [];
  const skippedExtSet = new Set<string>();
  const engineWarnings: string[] = [];

  let db: PGlite;
  let usedSnapshot = false;
  let capturedBootstrapSnapshot: Uint8Array | undefined;
  if (input.bootstrapSnapshot && input.bootstrapSnapshot.byteLength > 0) {
    try {
      db = new PGlite({ loadDataDir: new Blob([Buffer.from(input.bootstrapSnapshot)]) });
      await db.waitReady;
      usedSnapshot = true;
    } catch {
      db = new PGlite();
    }
  } else {
    db = new PGlite();
  }

  try {
    if (!usedSnapshot) {
      await db.exec(SUPABASE_BOOTSTRAP_SQL);
      if (input.captureBootstrapSnapshot) {
        try {
          const blob = await db.dumpDataDir("gzip");
          capturedBootstrapSnapshot = new Uint8Array(await blob.arrayBuffer());
        } catch {
          // Snapshot caching is an optimization only; never fail analysis.
        }
      }
    }

    for (const migration of ordered) {
      const dangerReason = hasDangerousSql(migration.sql);
      if (dangerReason) {
        findings.push({
          id: "pglite-dangerous-sql",
          severity: "critical",
          category: "db-migration",
          file: migration.filename,
          title: "Blocked unsafe SQL statement before sandbox execution",
          detail: dangerReason,
          remediation: "Remove filesystem/program commands from SQL migrations.",
        });
        continue;
      }

      const { preparedSql, skippedExtensions } = sanitizeMigrationSql(migration.sql);
      for (const ext of skippedExtensions) skippedExtSet.add(ext);

      try {
        await db.exec(preparedSql);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        engineWarnings.push(`${migration.filename}: ${msg}`);
        findings.push({
          id: "pglite-migration-warning",
          severity: "warning",
          category: "db-migration",
          file: migration.filename,
          title: "PGlite fail-open notice: migration statement skipped or unsupported",
          detail: `Ephemeral PGlite could not apply a statement cleanly (${msg}). Static SQL checks remain active.`,
        });
      }
    }

    const [tablesRes, enumsRes, fksRes] = await Promise.all([
      db.query<TableInfo>(`
        SELECT
          c.relname AS table_name,
          c.relrowsecurity AS rls_enabled,
          has_table_privilege('anon', c.oid, 'SELECT') AS anon_select
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind = 'r'
          AND c.relname NOT LIKE '_prisma_%'
          AND c.relname NOT LIKE '__drizzle_%'
        ORDER BY c.relname;
      `),
      db.query<EnumInfo>(`
        SELECT DISTINCT ON (t.typname)
          t.typname AS udt_name,
          e.enumlabel AS first_label
        FROM pg_type t
        JOIN pg_enum e ON e.enumtypid = t.oid
        JOIN pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public'
        ORDER BY t.typname, e.enumsortorder;
      `),
      db.query<ForeignKeyInfo>(`
        SELECT
          src_tbl.relname AS table_name,
          src_col.attname AS column_name,
          ref_ns.nspname AS ref_schema,
          ref_tbl.relname AS ref_table,
          ref_col.attname AS ref_column
        FROM pg_constraint con
        JOIN pg_class src_tbl ON src_tbl.oid = con.conrelid
        JOIN pg_namespace src_ns ON src_ns.oid = src_tbl.relnamespace
        JOIN pg_class ref_tbl ON ref_tbl.oid = con.confrelid
        JOIN pg_namespace ref_ns ON ref_ns.oid = ref_tbl.relnamespace
        JOIN pg_attribute src_col
          ON src_col.attrelid = con.conrelid AND src_col.attnum = con.conkey[1]
        JOIN pg_attribute ref_col
          ON ref_col.attrelid = con.confrelid AND ref_col.attnum = con.confkey[1]
        WHERE con.contype = 'f'
          AND src_ns.nspname = 'public';
      `),
    ]);

    const enumDefaults = new Map<string, string>();
    for (const row of enumsRes.rows) enumDefaults.set(row.udt_name, row.first_label);

    const fkByTable = new Map<string, Map<string, ForeignKeyInfo>>();
    for (const fk of fksRes.rows) {
      let map = fkByTable.get(fk.table_name);
      if (!map) {
        map = new Map();
        fkByTable.set(fk.table_name, map);
      }
      map.set(fk.column_name, fk);
    }

    const orderedTables = topoSortTables(tablesRes.rows, fksRes.rows);
    const seededRows = new Map<string, Record<string, unknown>>();
    const latestMigrationFile = ordered[ordered.length - 1]?.filename ?? "migrations";

    for (const table of orderedTables) {
      const tName = table.table_name;
      verifiedTables.push(tName);

      if (!table.rls_enabled && table.anon_select) {
        findings.push({
          id: "pglite-rls-disabled",
          severity: "critical",
          category: "db-rls",
          file: latestMigrationFile,
          title: `RLS is disabled on table \`public.${tName}\``,
          detail: `Verified in ephemeral Postgres: \`pg_class.relrowsecurity = false\` for \`public.${tName}\` while \`anon\` holds SELECT privilege.`,
          remediation: `Add \`ALTER TABLE public.${quoteIdent(tName)} ENABLE ROW LEVEL SECURITY;\` and explicit policies.`,
        });
      }

      const colsRes = await db.query<ColumnInfo>(
        `
        SELECT column_name, data_type, udt_name, is_nullable, column_default, is_identity, is_generated, character_maximum_length
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = $1
        ORDER BY ordinal_position;
      `,
        [tName],
      );

      const columns = colsRes.rows;
      const tableFks = fkByTable.get(tName) ?? new Map<string, ForeignKeyInfo>();
      const sensitiveTable = isSensitiveTable(tName, columns, tableFks);

      const colsToInsert = columns.filter(
        (c) =>
          c.is_identity !== "YES" &&
          c.is_generated !== "ALWAYS" &&
          (OWNER_COLUMN_NAMES.has(c.column_name.toLowerCase()) ||
            tableFks.has(c.column_name) ||
            (c.is_nullable === "NO" && c.column_default === null)),
      );

      let seeded = false;
      try {
        const insertRes =
          colsToInsert.length === 0
            ? await db.query<Record<string, unknown>>(
                `INSERT INTO public.${quoteIdent(tName)} DEFAULT VALUES RETURNING *;`,
              )
            : await db.query<Record<string, unknown>>(
                `INSERT INTO public.${quoteIdent(tName)} (${colsToInsert
                  .map((c) => quoteIdent(c.column_name))
                  .join(", ")}) VALUES (${colsToInsert
                  .map((c) => buildDummyValueSql(c, enumDefaults, tableFks, seededRows))
                  .join(", ")}) RETURNING *;`,
              );
        if (insertRes.rows[0]) seededRows.set(tName, insertRes.rows[0]);
        seeded = true;
      } catch {
        seeded = false;
      }

      if (!seeded) continue;

      try {
        let anonRows = 0;
        let completed = false;
        try {
          await db.transaction(async (tx) => {
            await tx.exec(`SET LOCAL ROLE anon;`);
            await tx.exec(`SET LOCAL request.jwt.claims = '{"role":"anon"}';`);
            const res = await tx.query(`SELECT 1 FROM public.${quoteIdent(tName)} LIMIT 1;`);
            anonRows = res.rows.length;
            completed = true;
            throw new ProbeRollbackSentinel();
          });
        } catch (err) {
          if (!(err instanceof ProbeRollbackSentinel && completed)) throw err;
        }

        if (anonRows > 0) {
          if (sensitiveTable || !table.rls_enabled) {
            findings.push({
              id: "pglite-anon-data-leak",
              severity: "critical",
              category: "db-rls",
              file: latestMigrationFile,
              title: `PGlite Proven Leak: \`anon\` role can SELECT rows from \`public.${tName}\``,
              detail: `SchemaWall booted ephemeral Postgres, seeded a User A row into \`public.${tName}\`, switched to \`SET LOCAL ROLE anon\`, and read ${anonRows} row(s).`,
              remediation: `Enable RLS and remove \`TO anon\` / \`TO PUBLIC\` \`USING (true)\` SELECT policies on \`public.${tName}\`.`,
            });
          } else {
            findings.push({
              id: "pglite-public-table-review",
              severity: "warning",
              category: "db-rls",
              file: latestMigrationFile,
              title: `REVIEW: Public lookup table \`public.${tName}\` is readable by \`anon\``,
              detail: `\`public.${tName}\` is readable by \`anon\` (no ownership or PII columns detected). Non-blocking review notice.`,
            });
          }
        }
      } catch {
        // Expected rejection
      }
    }

    return {
      findings,
      verifiedTables,
      skippedExtensions: Array.from(skippedExtSet).sort(),
      engineWarnings,
      bootstrapSnapshot: capturedBootstrapSnapshot,
    };
  } finally {
    await db.close();
  }
}

async function main(): Promise<void> {
  const input = workerData as WorkerInput;
  if (input.mode === "snapshot") {
    const snapshot = await createBootstrapSnapshot();
    parentPort?.postMessage({ ok: true, snapshot });
    return;
  }

  const result = await runCoreAnalysisInWorker(input);
  parentPort?.postMessage({ ok: true, result });
}

main().catch((err) => {
  parentPort?.postMessage({
    ok: false,
    error: err instanceof Error ? err.message : String(err),
  });
});
