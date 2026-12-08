export type Severity = "critical" | "high" | "warning";

export type Category = "db-rls" | "db-migration" | "db-security" | "anti-bypass";

export type AccessCellState = "ok" | "leak" | "review" | "n/a" | "unverified";

export interface AccessMatrixRow {
  table: string;
  rlsEnabled: boolean;
  seeded: boolean;
  anon: {
    select: AccessCellState;
    insert: AccessCellState;
    update: AccessCellState;
    delete: AccessCellState;
  };
  otherUser: {
    select: AccessCellState;
    update: AccessCellState;
    delete: AccessCellState;
  };
}

export interface Finding {
  id: string;
  severity: Severity;
  category: Category;
  file: string;
  line?: number;
  title: string;
  detail: string;
  remediation?: string;
}

export interface PrFileInput {
  filename: string;
  /** Unified diff patch (present for GitHub PR files or git diff). */
  patch?: string;
  /** Full file contents at PR head (optional; useful for static & local scans). */
  content?: string;
}

export interface SqlMigrationFile {
  filename: string;
  sql: string;
}

export interface AnalysisInput {
  prFiles: PrFileInput[];
  /** Full ordered list of SQL migrations in the repo (applied in ascending filename order). */
  migrations: SqlMigrationFile[];
  /** Optional override for Polar/upgrade CTA URL shown in PR comments. */
  upgradeUrl?: string;
  /** Table/view names touched in this PR for PR diff ratchet (untouched tables downgrade to warning). */
  changedTables?: string[];
  /** Admin-approved public tables excluded from anon SELECT blocking. */
  allowedPublicTables?: string[];
  /** Hard timeout in ms for isolated PGlite worker execution (default: 8000). */
  pgliteTimeoutMs?: number;
}

export interface AnalysisSummary {
  critical: number;
  high: number;
  warning: number;
  total: number;
}

export interface AnalysisResult {
  blocked: boolean;
  summary: AnalysisSummary;
  findings: Finding[];
  executionMs: number;
  pgliteVerifiedTables: string[];
  pgliteUnverifiedTables?: string[];
  accessMatrix?: AccessMatrixRow[];
  pgliteSkippedExtensions: string[];
  pgliteEngineWarnings: string[];
  pgliteTimedOut: boolean;
}
