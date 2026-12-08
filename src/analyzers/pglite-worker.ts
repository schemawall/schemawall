import { PGlite } from "@electric-sql/pglite";
import fs from "node:fs";
import path from "node:path";
import { parentPort, workerData } from "node:worker_threads";
import type { AccessMatrixRow, Finding, Severity, SqlMigrationFile } from "../types.js";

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
  "userid",
  "ownerid",
  "authorid",
  "accountid",
  "memberid",
  "profileid",
  "creatorid",
  "orgid",
  "tenantid",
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
  anon_insert: boolean;
  anon_update: boolean;
  anon_delete: boolean;
  auth_select: boolean;
  auth_insert: boolean;
  auth_update: boolean;
  auth_delete: boolean;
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

interface PolicyInfo {
  tablename: string;
  policyname: string;
  cmd: string;
  roles: string[] | string;
  qual: string | null;
  with_check: string | null;
}

interface ViewInfo {
  view_name: string;
  reloptions: string[] | null;
}

interface SecurityDefinerFnInfo {
  fn_name: string;
  arg_types: string;
}

interface CheckConstraintInfo {
  table_name: string;
  def: string;
}

interface TableCheckHints {
  allowedStrings: Map<string, string[]>;
  minNumbers: Map<string, number>;
}

interface TaggedFinding {
  finding: Finding;
  targetObject?: string;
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
  unverifiedTables: string[];
  accessMatrix: AccessMatrixRow[];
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
RETURNS uuid
LANGUAGE sql
VOLATILE
AS $$
  SELECT gen_random_uuid();
$$;

CREATE OR REPLACE FUNCTION public.uuid_generate_v4()
RETURNS uuid
LANGUAGE sql
VOLATILE
AS $$
  SELECT gen_random_uuid();
$$;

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
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::json->>'sub',
    NULLIF(current_setting('request.jwt.claim.sub', true), '')
  )::uuid;
$$;

CREATE OR REPLACE FUNCTION auth.role()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::json->>'role',
    NULLIF(current_setting('request.jwt.claim.role', true), ''),
    current_user
  );
$$;

CREATE OR REPLACE FUNCTION auth.jwt()
RETURNS jsonb
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::jsonb,
    '{}'::jsonb
  );
$$;

CREATE OR REPLACE FUNCTION auth.email()
RETURNS text
LANGUAGE sql
STABLE
AS $$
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
RETURNS text[]
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT string_to_array(regexp_replace(COALESCE(name, ''), '/[^/]*$', ''), '/');
$$;

CREATE OR REPLACE FUNCTION storage.filename(name text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT COALESCE(substring(name FROM '[^/]+$'), '');
$$;

CREATE OR REPLACE FUNCTION storage.extension(name text)
RETURNS text
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT COALESCE(substring(storage.filename(name) FROM '\\.([^.]+)$'), '');
$$;

GRANT USAGE ON SCHEMA public, auth, extensions, storage, realtime, vault TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION auth.uid(), auth.role(), auth.jwt(), auth.email() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION extensions.uuid_generate_v4(), public.uuid_generate_v4() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION storage.foldername(text), storage.filename(text), storage.extension(text) TO anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.buckets, storage.objects TO anon, authenticated, service_role;

-- Replicate Supabase default schema grants for tables/sequences created by migrations,
-- while respecting explicit REVOKE statements written inside those migrations.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO anon, authenticated;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO anon, authenticated;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
    WHERE n.nspname = 'public' AND t.typname = 'citext'
  ) THEN
    CREATE DOMAIN public.citext AS text;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
    WHERE n.nspname = 'extensions' AND t.typname = 'citext'
  ) THEN
    CREATE DOMAIN extensions.citext AS text;
  END IF;
END
$$;
GRANT USAGE ON DOMAIN public.citext, extensions.citext TO anon, authenticated, service_role;
`;

function quoteIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

function quoteLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function normalizeTableName(raw: string): string {
  return raw.trim().replace(/^public\./i, "").replace(/"/g, "").toLowerCase();
}

function stripSqlCommentsForSafetyCheck(sql: string): string {
  return sql.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/--.*$/gm, " ");
}

function hasDangerousSql(sql: string): string | null {
  const clean = stripSqlCommentsForSafetyCheck(sql);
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
    .replace(
      /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b[\s\S]*?\bUSING\s+(?:ivfflat|hnsw)\b[^;]*;/gi,
      "-- [schemawall-skipped-pgvector-index];",
    )
    .replace(/\bCREATE\s+(UNIQUE\s+)?INDEX\s+CONCURRENTLY\b/gi, (_, unique) =>
      unique ? "CREATE UNIQUE INDEX" : "CREATE INDEX",
    )
    .replace(/(?:extensions\.|public\.)?\bvector\s*\(\s*\d+\s*\)/gi, "real[]");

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

function buildCheckHintsByTable(rows: CheckConstraintInfo[]): Map<string, TableCheckHints> {
  const byTable = new Map<string, TableCheckHints>();
  const ensureTable = (tbl: string): TableCheckHints => {
    let hints = byTable.get(tbl);
    if (!hints) {
      hints = { allowedStrings: new Map(), minNumbers: new Map() };
      byTable.set(tbl, hints);
    }
    return hints;
  };

  for (const row of rows) {
    const hints = ensureTable(row.table_name);
    const anyMatches = row.def.matchAll(
      /(?:"([^"]+)"|([a-zA-Z_][a-zA-Z0-9_]*))\s*=\s*ANY\s*\(\s*ARRAY\[([^\]]+)\]/gi,
    );
    for (const m of anyMatches) {
      const colName = m[1] ?? m[2];
      const itemsRaw = m[3] ?? "";
      if (!colName) continue;
      const vals = Array.from(itemsRaw.matchAll(/'((?:''|[^'])*)'/g), (s) =>
        (s[1] ?? "").replace(/''/g, "'"),
      );
      if (vals.length > 0) {
        hints.allowedStrings.set(colName, vals);
      }
    }

    const numMatches = row.def.matchAll(
      /(?:"([^"]+)"|([a-zA-Z_][a-zA-Z0-9_]*))\s*(>=|>)\s*(-?\d+(?:\.\d+)?)/g,
    );
    for (const m of numMatches) {
      const colName = m[1] ?? m[2];
      const op = m[3];
      const rawVal = Number.parseFloat(m[4] ?? "");
      if (!colName || !Number.isFinite(rawVal)) continue;
      const candidate = op === ">" ? Math.floor(rawVal) + 1 : Math.ceil(rawVal);
      const prev = hints.minNumbers.get(colName);
      hints.minNumbers.set(colName, prev !== undefined ? Math.max(prev, candidate) : candidate);
    }
  }

  return byTable;
}

function buildDummyValueSql(
  col: ColumnInfo,
  enumDefaults: Map<string, string>,
  fkTargets: Map<string, ForeignKeyInfo>,
  seededRows: Map<string, Record<string, unknown>>,
  variant: 1 | 2 = 1,
  checkHints?: TableCheckHints,
): string {
  const nameLower = col.column_name.toLowerCase();
  const dataType = col.data_type.toLowerCase();
  const udt = col.udt_name.toLowerCase();

  const fk = fkTargets.get(col.column_name);
  if (fk) {
    if (fk.ref_schema === "auth" && fk.ref_table === "users" && fk.ref_column === "id") {
      const targetUuid = variant === 1 ? USER_A_UUID : USER_B_UUID;
      return udt === "uuid" || dataType === "uuid"
        ? `'${targetUuid}'::uuid`
        : `'${targetUuid}'`;
    }
    if (fk.ref_schema === "public") {
      const parentRow = seededRows.get(fk.ref_table);
      if (parentRow && fk.ref_column in parentRow) {
        return formatSeededValueSql(parentRow[fk.ref_column], col);
      }
    }
  }

  if (OWNER_COLUMN_NAMES.has(nameLower)) {
    const targetUuid = variant === 1 ? USER_A_UUID : USER_B_UUID;
    return udt === "uuid" || dataType === "uuid"
      ? `'${targetUuid}'::uuid`
      : `'${targetUuid}'`;
  }

  const allowedVals = checkHints?.allowedStrings.get(col.column_name);
  if (allowedVals && allowedVals.length > 0) {
    const picked = allowedVals[variant === 1 ? 0 : Math.min(1, allowedVals.length - 1)]!;
    return quoteLiteral(picked);
  }

  if (dataType === "user-defined") {
    const firstLabel = enumDefaults.get(udt) ?? enumDefaults.get(col.udt_name);
    if (firstLabel !== undefined) {
      return `${quoteLiteral(firstLabel)}::${quoteIdent(col.udt_name)}`;
    }
  }

  if (udt === "uuid" || dataType === "uuid") {
    return variant === 1
      ? `'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'::uuid`
      : `'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'::uuid`;
  }
  if (dataType === "boolean" || udt === "bool") return variant === 1 ? "false" : "true";
  if (
    dataType === "integer" ||
    dataType === "bigint" ||
    dataType === "smallint" ||
    dataType === "numeric" ||
    dataType === "double precision" ||
    dataType === "real" ||
    udt.startsWith("int") ||
    udt === "float4" ||
    udt === "float8"
  ) {
    const minNum = checkHints?.minNumbers.get(col.column_name);
    const baseNum = minNum !== undefined ? minNum : 1;
    return String(variant === 1 ? baseNum : baseNum + 1);
  }
  if (dataType.includes("timestamp") || dataType === "date") return "now()";
  if (
    dataType.includes("time without") ||
    dataType.includes("time with") ||
    udt === "time" ||
    udt === "timetz"
  ) {
    return "'12:00:00'";
  }
  if (dataType === "interval" || udt === "interval") return "'1 hour'::interval";
  if (dataType === "jsonb") return `'{}'::jsonb`;
  if (dataType === "json") return `'{}'::json`;
  if (dataType === "bytea" || udt === "bytea") return `'\\x736368656d6177616c6c'::bytea`;
  if (dataType === "inet" || udt === "inet") return `'127.0.0.1'::inet`;
  if (dataType === "cidr" || udt === "cidr") return `'127.0.0.0/8'::cidr`;
  if (dataType === "tsvector" || udt === "tsvector") return `'schemawall'::tsvector`;
  if (dataType === "array" || udt.startsWith("_")) return `'{}'`;

  if (nameLower.includes("email")) {
    const emailVal = variant === 1 ? "user-a@schemawall.local" : "user-b@schemawall.local";
    if (col.character_maximum_length !== null && col.character_maximum_length > 0 && col.character_maximum_length < emailVal.length) {
      const compact = variant === 1 ? "a@b.c" : "b@b.c";
      return quoteLiteral(compact.slice(0, col.character_maximum_length));
    }
    return quoteLiteral(emailVal);
  }
  if (/(?:^|_)url$|^website$|_link$/i.test(nameLower)) {
    const urlVal = variant === 1 ? "https://schemawall.local/a" : "https://schemawall.local/b";
    if (col.character_maximum_length !== null && col.character_maximum_length > 0) {
      return quoteLiteral(urlVal.slice(0, col.character_maximum_length));
    }
    return quoteLiteral(urlVal);
  }

  const baseText = variant === 1 ? "schemawall_a" : "schemawall_b";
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
    if (OWNER_COLUMN_NAMES.has(colLower) || SENSITIVE_NAME_RE.test(colLower)) {
      return true;
    }
    const fk = tableFks.get(col.column_name);
    if (fk && fk.ref_schema === "auth" && fk.ref_table === "users") {
      return true;
    }
  }
  return false;
}

function parsePolicyRoles(raw: string[] | string): string[] {
  if (Array.isArray(raw)) return raw.map((r) => r.toLowerCase());
  return raw
    .replace(/^\{|\}$/g, "")
    .split(",")
    .map((r) => r.trim().toLowerCase())
    .filter(Boolean);
}

async function runRolledBackRoleProbe<T>(
  db: PGlite,
  role: "anon" | "authenticated",
  claimsJson: string,
  fn: (tx: {
    exec: (sql: string) => Promise<unknown>;
    query: <R>(sql: string) => Promise<{ rows: R[]; affectedRows?: number }>;
  }) => Promise<T>,
): Promise<T> {
  let captured!: T;
  let completed = false;
  const escapedClaims = claimsJson.replace(/'/g, "''");

  try {
    await db.transaction(async (tx) => {
      await tx.exec(`SET LOCAL ROLE ${role};`);
      await tx.exec(`SET LOCAL request.jwt.claims = '${escapedClaims}';`);
      captured = await fn(tx);
      completed = true;
      throw new ProbeRollbackSentinel();
    });
  } catch (err) {
    if (err instanceof ProbeRollbackSentinel && completed) {
      return captured;
    }
    throw err;
  }

  return captured;
}

function applyRatchet(
  tagged: TaggedFinding[],
  changedTables?: string[],
): Finding[] {
  if (!changedTables || changedTables.length === 0) {
    return tagged.map((t) => t.finding);
  }
  const changedSet = new Set(changedTables.map(normalizeTableName));
  return tagged.map(({ finding, targetObject }) => {
    if (
      targetObject &&
      !changedSet.has(normalizeTableName(targetObject)) &&
      (finding.severity === "critical" || finding.severity === "high")
    ) {
      const downgraded: Severity = "warning";
      return {
        ...finding,
        severity: downgraded,
        title: `[Pre-existing] ${finding.title}`,
      };
    }
    return finding;
  });
}

export async function createBootstrapSnapshot(): Promise<Uint8Array> {
  const db = new PGlite();
  try {
    await db.exec(SUPABASE_BOOTSTRAP_SQL);
    const blob = await db.dumpDataDir("gzip");
    return new Uint8Array(await blob.arrayBuffer());
  } finally {
    await db.close();
  }
}

async function runAnalysisInWorker(input: AnalyzeWorkerInput): Promise<AnalyzeWorkerOutput> {
  if (input.migrations.length === 0) {
    return {
      findings: [],
      verifiedTables: [],
      unverifiedTables: [],
      accessMatrix: [],
      skippedExtensions: [],
      engineWarnings: [],
    };
  }

  const ordered = [...input.migrations].sort((a, b) => a.filename.localeCompare(b.filename));
  const taggedFindings: TaggedFinding[] = [];
  const verifiedTables: string[] = [];
  const unverifiedTables: string[] = [];
  const accessMatrix: AccessMatrixRow[] = [];
  const skippedExtSet = new Set<string>();
  const engineWarnings: string[] = [];
  const allowedPublicSet = new Set((input.allowedPublicTables ?? []).map(normalizeTableName));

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
        taggedFindings.push({
          finding: {
            id: "pglite-dangerous-sql",
            severity: "critical",
            category: "db-security",
            file: migration.filename,
            title: "Blocked unsafe SQL statement before sandbox execution",
            detail: dangerReason,
            remediation: "Remove filesystem/program commands from SQL migrations.",
          },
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
        taggedFindings.push({
          finding: {
            id: "pglite-migration-warning",
            severity: "warning",
            category: "db-migration",
            file: migration.filename,
            title: "PGlite fail-open notice: migration statement skipped or unsupported",
            detail: `Ephemeral PGlite could not apply a statement cleanly (${msg}). Static SQL checks remain active.`,
            remediation: "Review PostgreSQL syntax compatibility if this migration is expected to run on Supabase.",
          },
        });
      }
    }

    const [tablesRes, enumsRes, fksRes, policiesRes, viewsRes, secDefFnsRes, checkConsRes] = await Promise.all([
      db.query<TableInfo>(`
        SELECT
          c.relname AS table_name,
          c.relrowsecurity AS rls_enabled,
          has_table_privilege('anon', c.oid, 'SELECT') AS anon_select,
          has_table_privilege('anon', c.oid, 'INSERT') AS anon_insert,
          has_table_privilege('anon', c.oid, 'UPDATE') AS anon_update,
          has_table_privilege('anon', c.oid, 'DELETE') AS anon_delete,
          has_table_privilege('authenticated', c.oid, 'SELECT') AS auth_select,
          has_table_privilege('authenticated', c.oid, 'INSERT') AS auth_insert,
          has_table_privilege('authenticated', c.oid, 'UPDATE') AS auth_update,
          has_table_privilege('authenticated', c.oid, 'DELETE') AS auth_delete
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
      db.query<PolicyInfo>(`
        SELECT tablename, policyname, cmd, roles, qual, with_check
        FROM pg_policies
        WHERE schemaname = 'public';
      `),
      db.query<ViewInfo>(`
        SELECT c.relname AS view_name, c.reloptions
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind = 'v'
        ORDER BY c.relname;
      `),
      db.query<SecurityDefinerFnInfo>(`
        SELECT
          p.proname AS fn_name,
          pg_get_function_identity_arguments(p.oid) AS arg_types
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'public'
          AND p.prosecdef = true
          AND p.prorettype <> 'trigger'::regtype
          AND has_function_privilege('anon', p.oid, 'EXECUTE')
        ORDER BY p.proname;
      `),
      db.query<CheckConstraintInfo>(`
        SELECT
          c.relname AS table_name,
          pg_get_constraintdef(con.oid) AS def
        FROM pg_constraint con
        JOIN pg_class c ON c.oid = con.conrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE con.contype = 'c'
          AND n.nspname = 'public';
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

    const policiesByTable = new Map<string, PolicyInfo[]>();
    for (const p of policiesRes.rows) {
      const list = policiesByTable.get(p.tablename) ?? [];
      list.push(p);
      policiesByTable.set(p.tablename, list);
    }

    const checkHintsByTable = buildCheckHintsByTable(checkConsRes.rows);

    const orderedTables = topoSortTables(tablesRes.rows, fksRes.rows);
    const seededRows = new Map<string, Record<string, unknown>>();
    const latestMigrationFile = ordered[ordered.length - 1]?.filename ?? "migrations";

    for (const table of orderedTables) {
      const tName = table.table_name;

      const hasAnyGrant =
        table.anon_select ||
        table.anon_insert ||
        table.anon_update ||
        table.anon_delete ||
        table.auth_select ||
        table.auth_insert ||
        table.auth_update ||
        table.auth_delete;

      if (!table.rls_enabled && hasAnyGrant) {
        taggedFindings.push({
          targetObject: tName,
          finding: {
            id: "pglite-rls-disabled",
            severity: "critical",
            category: "db-rls",
            file: latestMigrationFile,
            title: `RLS is disabled on table \`public.${tName}\` with active role GRANTs`,
            detail: `Verified in ephemeral Postgres: \`pg_class.relrowsecurity = false\` for \`public.${tName}\` while \`anon\`/\`authenticated\` hold table privileges.`,
            remediation: `Add \`ALTER TABLE public.${quoteIdent(tName)} ENABLE ROW LEVEL SECURITY;\` and explicit policies.`,
          },
        });
      }

      const colsRes = await db.query<ColumnInfo>(
        `
        SELECT
          column_name,
          data_type,
          udt_name,
          is_nullable,
          column_default,
          is_identity,
          is_generated,
          character_maximum_length
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = $1
        ORDER BY ordinal_position;
      `,
        [tName],
      );

      const columns = colsRes.rows;
      const tableCheckHints = checkHintsByTable.get(tName);
      const tableFks = fkByTable.get(tName) ?? new Map<string, ForeignKeyInfo>();
      const ownerCols = columns.filter((c) => {
        const fk = tableFks.get(c.column_name);
        return (
          OWNER_COLUMN_NAMES.has(c.column_name.toLowerCase()) ||
          (fk?.ref_schema === "auth" && fk.ref_table === "users")
        );
      });
      const hasOwnerColumn = ownerCols.length > 0;
      const sensitiveTable = isSensitiveTable(tName, columns, tableFks);
      const isAllowedPublic = allowedPublicSet.has(normalizeTableName(tName));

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
                  .map((c) => buildDummyValueSql(c, enumDefaults, tableFks, seededRows, 1, tableCheckHints))
                  .join(", ")}) RETURNING *;`,
              );
        if (insertRes.rows[0]) seededRows.set(tName, insertRes.rows[0]);
        seeded = true;
      } catch {
        seeded = false;
      }

      if (!seeded) {
        unverifiedTables.push(tName);
        accessMatrix.push({
          table: tName,
          rlsEnabled: table.rls_enabled,
          seeded: false,
          anon: {
            select: "unverified",
            insert: "unverified",
            update: "unverified",
            delete: "unverified",
          },
          otherUser: {
            select: "unverified",
            update: "unverified",
            delete: "unverified",
          },
        });
        continue;
      }

      verifiedTables.push(tName);
      const matrixRow: AccessMatrixRow = {
        table: tName,
        rlsEnabled: table.rls_enabled,
        seeded: true,
        anon: {
          select: "ok",
          insert: "ok",
          update: "ok",
          delete: "ok",
        },
        otherUser: hasOwnerColumn
          ? { select: "ok", update: "ok", delete: "ok" }
          : { select: "n/a", update: "n/a", delete: "n/a" },
      };

      const updatableCol =
        columns.find((c) => c.is_identity !== "YES" && c.is_generated !== "ALWAYS") ?? columns[0];
      const blindUpdatableCol =
        columns.find((c) => {
          const lower = c.column_name.toLowerCase();
          return (
            c.is_identity !== "YES" &&
            c.is_generated !== "ALWAYS" &&
            lower !== "id" &&
            !OWNER_COLUMN_NAMES.has(lower) &&
            !tableFks.has(c.column_name)
          );
        }) ?? updatableCol;

      // 1. Probe anon SELECT
      try {
        const anonSelectCount = await runRolledBackRoleProbe(
          db,
          "anon",
          '{"role":"anon"}',
          async (tx) => {
            const res = await tx.query(`SELECT 1 FROM public.${quoteIdent(tName)} LIMIT 1;`);
            return res.rows.length;
          },
        );

        if (anonSelectCount > 0 && !isAllowedPublic) {
          const tablePolicies = policiesByTable.get(tName) ?? [];
          const hasExplicitAnonSelectPolicy = tablePolicies.some((p) => {
            const roles = parsePolicyRoles(p.roles);
            const isSelect = p.cmd === "SELECT" || p.cmd === "ALL";
            return isSelect && (roles.includes("anon") || roles.includes("public"));
          });

          if (sensitiveTable || !table.rls_enabled) {
            matrixRow.anon.select = "leak";
            taggedFindings.push({
              targetObject: tName,
              finding: {
                id: "pglite-anon-data-leak",
                severity: "critical",
                category: "db-rls",
                file: latestMigrationFile,
                title: `PGlite Proven Leak: \`anon\` role can SELECT rows from \`public.${tName}\``,
                detail: `SchemaWall booted ephemeral Postgres, seeded a User A row into \`public.${tName}\`, switched to \`SET LOCAL ROLE anon\`, and read ${anonSelectCount} row(s).`,
                remediation: `Enable RLS and remove \`TO anon\` / \`TO PUBLIC\` \`USING (true)\` SELECT policies on \`public.${tName}\`, or comment \`/schemawall allow-public public.${tName}\` if intentionally public.`,
              },
            });
          } else {
            matrixRow.anon.select = "review";
            taggedFindings.push({
              targetObject: tName,
              finding: {
                id: "pglite-public-table-review",
                severity: "warning",
                category: "db-rls",
                file: latestMigrationFile,
                title: `REVIEW: Public lookup table \`public.${tName}\` is readable by \`anon\``,
                detail: hasExplicitAnonSelectPolicy
                  ? `Explicit public SELECT policy detected on \`public.${tName}\` (no ownership or PII columns found). Non-blocking review notice.`
                  : `\`public.${tName}\` is readable by \`anon\` (no ownership or PII columns detected).`,
                remediation: `If this table is intentionally public, an Admin can comment \`/schemawall allow-public public.${tName}\` on the PR to silence future notices.`,
              },
            });
          }
        }
      } catch {
        // Permission denied / RLS rejection = expected
      }

      // 2. Probe anon INSERT
      try {
        const insertSql =
          colsToInsert.length === 0
            ? `INSERT INTO public.${quoteIdent(tName)} DEFAULT VALUES RETURNING 1;`
            : `INSERT INTO public.${quoteIdent(tName)} (${colsToInsert
                .map((c) => quoteIdent(c.column_name))
                .join(", ")}) VALUES (${colsToInsert
                .map((c) => buildDummyValueSql(c, enumDefaults, tableFks, seededRows, 2, tableCheckHints))
                .join(", ")}) RETURNING 1;`;

        const inserted = await runRolledBackRoleProbe(
          db,
          "anon",
          '{"role":"anon"}',
          async (tx) => {
            const res = await tx.query(insertSql);
            return res.rows.length;
          },
        );
        if (inserted > 0) {
          matrixRow.anon.insert = "leak";
          taggedFindings.push({
            targetObject: tName,
            finding: {
              id: "pglite-anon-write-leak",
              severity: "critical",
              category: "db-rls",
              file: latestMigrationFile,
              title: `PGlite Proven Write Leak: \`anon\` role can INSERT into \`public.${tName}\``,
              detail: `Unauthenticated \`anon\` successfully inserted a row into \`public.${tName}\` inside ephemeral Postgres.`,
              remediation: `Revoke \`INSERT\` from \`anon\` or restrict \`WITH CHECK\` policy to \`authenticated\` owners.`,
            },
          });
        }
      } catch {
        // Expected rejection
      }

      // 3. Probe anon UPDATE (blind write first so strict SELECT RLS doesn't mask open UPDATE policies)
      if (blindUpdatableCol) {
        let anonUpdated = 0;
        let blindFailed = false;
        try {
          const dummyValSql = buildDummyValueSql(
            blindUpdatableCol,
            enumDefaults,
            tableFks,
            seededRows,
            2,
            tableCheckHints,
          );
          anonUpdated = await runRolledBackRoleProbe(
            db,
            "anon",
            '{"role":"anon"}',
            async (tx) => {
              const colId = quoteIdent(blindUpdatableCol.column_name);
              const res = await tx.query(`UPDATE public.${quoteIdent(tName)} SET ${colId} = ${dummyValSql};`);
              return res.affectedRows ?? 0;
            },
          );
        } catch {
          blindFailed = true;
        }
        if (blindFailed && updatableCol) {
          try {
            anonUpdated = await runRolledBackRoleProbe(
              db,
              "anon",
              '{"role":"anon"}',
              async (tx) => {
                const colId = quoteIdent(updatableCol.column_name);
                const res = await tx.query(
                  `UPDATE public.${quoteIdent(tName)} SET ${colId} = ${colId} RETURNING 1;`,
                );
                return res.rows.length;
              },
            );
          } catch {
            anonUpdated = 0;
          }
        }
        if (anonUpdated > 0) {
          matrixRow.anon.update = "leak";
          taggedFindings.push({
            targetObject: tName,
            finding: {
              id: "pglite-anon-write-leak",
              severity: "critical",
              category: "db-rls",
              file: latestMigrationFile,
              title: `PGlite Proven Write Leak: \`anon\` role can UPDATE rows in \`public.${tName}\``,
              detail: `Unauthenticated \`anon\` updated ${anonUpdated} row(s) in \`public.${tName}\` inside ephemeral Postgres.`,
              remediation: `Revoke \`UPDATE\` from \`anon\` and enforce owner checks on \`authenticated\` UPDATE policies.`,
            },
          });
        }
      }

      // 4. Probe anon DELETE (no RETURNING so strict SELECT policies don't hide blind DELETE leaks)
      try {
        const deleted = await runRolledBackRoleProbe(
          db,
          "anon",
          '{"role":"anon"}',
          async (tx) => {
            const res = await tx.query(`DELETE FROM public.${quoteIdent(tName)};`);
            return res.affectedRows ?? 0;
          },
        );
        if (deleted > 0) {
          matrixRow.anon.delete = "leak";
          taggedFindings.push({
            targetObject: tName,
            finding: {
              id: "pglite-anon-write-leak",
              severity: "critical",
              category: "db-rls",
              file: latestMigrationFile,
              title: `PGlite Proven Write Leak: \`anon\` role can DELETE rows from \`public.${tName}\``,
              detail: `Unauthenticated \`anon\` deleted ${deleted} row(s) from \`public.${tName}\` inside ephemeral Postgres.`,
              remediation: `Revoke \`DELETE\` from \`anon\` and enforce owner checks on \`authenticated\` DELETE policies.`,
            },
          });
        }
      } catch {
        // Expected rejection
      }

      // 5. Cross-tenant authenticated User B CRUD probes
      if (hasOwnerColumn) {
        const claimsB = JSON.stringify({ sub: USER_B_UUID, role: "authenticated" });
        const ownerColList = ownerCols.map((c) => c.column_name).join(", ");
        const firstOwnerCol = ownerCols[0]?.column_name ?? "user_id";

        try {
          const selectB = await runRolledBackRoleProbe(db, "authenticated", claimsB, async (tx) => {
            const res = await tx.query(`SELECT 1 FROM public.${quoteIdent(tName)} LIMIT 1;`);
            return res.rows.length;
          });
          if (selectB > 0) {
            matrixRow.otherUser.select = "leak";
            taggedFindings.push({
              targetObject: tName,
              finding: {
                id: "pglite-cross-tenant-leak",
                severity: "critical",
                category: "db-rls",
                file: latestMigrationFile,
                title: `PGlite Proven Cross-Tenant SELECT Leak on \`public.${tName}\``,
                detail: `Authenticated User B (\`sub=${USER_B_UUID}\`) read User A's row from \`public.${tName}\` despite ownership column(s) (${ownerColList}).`,
                remediation: `Scope SELECT/ALL policies with \`USING ((SELECT auth.uid()) = ${firstOwnerCol})\`.`,
              },
            });
          }
        } catch {
          // Expected rejection
        }

        if (blindUpdatableCol) {
          let updateB = 0;
          let blindUpdateBFailed = false;
          try {
            const dummyValSql = buildDummyValueSql(
              blindUpdatableCol,
              enumDefaults,
              tableFks,
              seededRows,
              2,
              tableCheckHints,
            );
            updateB = await runRolledBackRoleProbe(
              db,
              "authenticated",
              claimsB,
              async (tx) => {
                const colId = quoteIdent(blindUpdatableCol.column_name);
                const res = await tx.query(
                  `UPDATE public.${quoteIdent(tName)} SET ${colId} = ${dummyValSql};`,
                );
                return res.affectedRows ?? 0;
              },
            );
          } catch {
            blindUpdateBFailed = true;
          }
          if (blindUpdateBFailed && updatableCol) {
            try {
              updateB = await runRolledBackRoleProbe(
                db,
                "authenticated",
                claimsB,
                async (tx) => {
                  const colId = quoteIdent(updatableCol.column_name);
                  const res = await tx.query(
                    `UPDATE public.${quoteIdent(tName)} SET ${colId} = ${colId} RETURNING 1;`,
                  );
                  return res.rows.length;
                },
              );
            } catch {
              updateB = 0;
            }
          }
          if (updateB > 0) {
            matrixRow.otherUser.update = "leak";
            taggedFindings.push({
              targetObject: tName,
              finding: {
                id: "pglite-cross-tenant-leak",
                severity: "critical",
                category: "db-rls",
                file: latestMigrationFile,
                title: `PGlite Proven Cross-Tenant UPDATE Leak on \`public.${tName}\``,
                detail: `Authenticated User B (\`sub=${USER_B_UUID}\`) updated User A's row in \`public.${tName}\`.`,
                remediation: `Scope UPDATE policy with \`USING ((SELECT auth.uid()) = ${firstOwnerCol}) WITH CHECK ((SELECT auth.uid()) = ${firstOwnerCol})\`.`,
              },
            });
          }
        }

        try {
          const deleteB = await runRolledBackRoleProbe(db, "authenticated", claimsB, async (tx) => {
            const res = await tx.query(`DELETE FROM public.${quoteIdent(tName)};`);
            return res.affectedRows ?? 0;
          });
          if (deleteB > 0) {
            matrixRow.otherUser.delete = "leak";
            taggedFindings.push({
              targetObject: tName,
              finding: {
                id: "pglite-cross-tenant-leak",
                severity: "critical",
                category: "db-rls",
                file: latestMigrationFile,
                title: `PGlite Proven Cross-Tenant DELETE Leak on \`public.${tName}\``,
                detail: `Authenticated User B (\`sub=${USER_B_UUID}\`) deleted User A's row from \`public.${tName}\`.`,
                remediation: `Scope DELETE policy with \`USING ((SELECT auth.uid()) = ${firstOwnerCol})\`.`,
              },
            });
          }
          } catch {
          // Expected rejection
        }
      }

      accessMatrix.push(matrixRow);
    }

    // 6. Inspect public views missing security_invoker = true
    for (const view of viewsRes.rows) {
      const hasInvoker = (view.reloptions ?? []).some((opt) =>
        /^security_invoker\s*=\s*(?:true|on|1)$/i.test(opt),
      );
      if (hasInvoker) continue;

      const isAllowedPublicView = allowedPublicSet.has(normalizeTableName(view.view_name));
      if (isAllowedPublicView) continue;

      let anonReadRows = 0;
      try {
        anonReadRows = await runRolledBackRoleProbe(db, "anon", '{"role":"anon"}', async (tx) => {
          const res = await tx.query(`SELECT 1 FROM public.${quoteIdent(view.view_name)} LIMIT 1;`);
          return res.rows.length;
        });
      } catch {
        anonReadRows = 0;
      }

      if (anonReadRows > 0) {
        taggedFindings.push({
          targetObject: view.view_name,
          finding: {
            id: "pglite-security-definer-view",
            severity: "high",
            category: "db-security",
            file: latestMigrationFile,
            title: `SECURITY DEFINER view \`public.${view.view_name}\` bypasses RLS for \`anon\``,
            detail: `View \`public.${view.view_name}\` executes with owner privileges (missing \`security_invoker = true\`), allowing \`anon\` to read ${anonReadRows} underlying row(s).`,
            remediation: `Recreate the view with \`WITH (security_invoker = true)\` or \`ALTER VIEW public.${quoteIdent(view.view_name)} SET (security_invoker = true);\`.`,
          },
        });
      } else {
        taggedFindings.push({
          targetObject: view.view_name,
          finding: {
            id: "pglite-view-missing-security-invoker",
            severity: "warning",
            category: "db-security",
            file: latestMigrationFile,
            title: `View \`public.${view.view_name}\` omits \`security_invoker = true\``,
            detail: `PostgreSQL views default to view-owner permissions (effectively SECURITY DEFINER).`,
            remediation: `Add \`WITH (security_invoker = true)\` to \`CREATE OR REPLACE VIEW public.${quoteIdent(view.view_name)}\`.`,
          },
        });
      }
    }

    // 7. Inspect SECURITY DEFINER functions executable by anon
    for (const fn of secDefFnsRes.rows) {
      taggedFindings.push({
        targetObject: fn.fn_name,
        finding: {
          id: "pglite-security-definer-anon-exec",
          severity: "high",
          category: "db-security",
          file: latestMigrationFile,
          title: `SECURITY DEFINER function \`public.${fn.fn_name}(${fn.arg_types})\` is executable by \`anon\``,
          detail: `Function runs with owner privileges (bypassing RLS) and \`anon\` holds \`EXECUTE\` privilege via PostgREST RPC.`,
          remediation: `Run \`REVOKE EXECUTE ON FUNCTION public.${quoteIdent(fn.fn_name)}(${fn.arg_types}) FROM PUBLIC, anon;\` and grant only to \`authenticated\`/\`service_role\` if needed.`,
        },
      });
    }

    return {
      findings: applyRatchet(taggedFindings, input.changedTables),
      verifiedTables,
      unverifiedTables,
      accessMatrix,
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

  const result = await runAnalysisInWorker(input);
  parentPort?.postMessage({ ok: true, result });
}

async function writeBootstrapSnapshotFile(outputPath: string): Promise<void> {
  const snapshot = await createBootstrapSnapshot();
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, snapshot);
  console.log(`Wrote SchemaWall PGlite bootstrap snapshot (${snapshot.byteLength} bytes) to ${outputPath}`);
}

const writeIdx = process.argv.indexOf("--write-snapshot");
if (!parentPort && writeIdx !== -1) {
  const outPath = process.argv[writeIdx + 1];
  if (!outPath) {
    console.error("Usage: node dist/analyzers/pglite-worker.js --write-snapshot <output-path>");
    process.exit(1);
  }
  writeBootstrapSnapshotFile(outPath)
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
} else if (parentPort) {
  main().catch((err) => {
    parentPort?.postMessage({
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  });
}
