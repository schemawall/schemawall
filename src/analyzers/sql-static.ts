import type { Finding, PrFileInput } from "../types.js";
import { extractTargetLines } from "./diff-utils.js";

const SQL_FILE_RE = /\.sql$/i;

/**
 * Strips SQL line comments (`-- ...`) and block comments (`/* ... * /`) while preserving newlines
 * and single-quoted string literals so line numbers remain accurate without comment false positives.
 */
function stripSqlCommentsPreserveLines(sql: string): string {
  let out = "";
  let i = 0;
  let inSingleQuote = false;
  let inBlockComment = false;
  let inLineComment = false;

  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += "\n";
      } else {
        out += " ";
      }
      i += 1;
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        out += "  ";
        i += 2;
      } else {
        out += ch === "\n" ? "\n" : " ";
        i += 1;
      }
      continue;
    }

    if (inSingleQuote) {
      out += ch;
      if (ch === "'" && next === "'") {
        out += "'";
        i += 2;
      } else {
        if (ch === "'") {
          inSingleQuote = false;
        }
        i += 1;
      }
      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      inLineComment = true;
      out += "  ";
      i += 2;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlockComment = true;
      out += "  ";
      i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

/**
 * Static analyzer for SQL migrations in PR diffs/files.
 * Catches destructive DDL, lock hazards, excessive GRANTs, and permissive RLS definitions.
 */
export function analyzeSqlStatic(prFiles: PrFileInput[]): Finding[] {
  const findings: Finding[] = [];

  for (const file of prFiles) {
    if (!SQL_FILE_RE.test(file.filename)) {
      continue;
    }

    const lines = extractTargetLines(file);
    const cleanedLines = stripSqlCommentsPreserveLines(lines.map((l) => l.text).join("\n")).split(
      "\n",
    );
    const fullText = stripSqlCommentsPreserveLines(
      file.content ?? lines.map((l) => l.text).join("\n"),
    );

    for (let idx = 0; idx < lines.length; idx++) {
      const lineNumber = lines[idx]!.lineNumber;
      const clean = (cleanedLines[idx] ?? "").trim();
      if (!clean) continue;

      if (/\bDROP\s+TABLE\b/i.test(clean)) {
        findings.push({
          id: "sql-drop-table",
          severity: "critical",
          category: "db-migration",
          file: file.filename,
          line: lineNumber,
          title: "Destructive migration: DROP TABLE detected",
          detail: `Line executes \`${clean}\`, permanently deleting table data.`,
          remediation:
            "Rename/deprecate the table first or confirm intentional data purge via a separate manual runbook.",
        });
      }

      if (/\bTRUNCATE\s+(?:TABLE\s+)?/i.test(clean)) {
        findings.push({
          id: "sql-truncate",
          severity: "critical",
          category: "db-migration",
          file: file.filename,
          line: lineNumber,
          title: "Destructive migration: TRUNCATE detected",
          detail: `Line executes \`${clean}\`, wiping all rows in the target table.`,
          remediation: "Remove TRUNCATE from automated migration scripts.",
        });
      }

      if (/\bALTER\s+TABLE\b.*\bDROP\s+COLUMN\b/i.test(clean) || /\bDROP\s+COLUMN\b/i.test(clean)) {
        findings.push({
          id: "sql-drop-column",
          severity: "high",
          category: "db-migration",
          file: file.filename,
          line: lineNumber,
          title: "Breaking schema change: DROP COLUMN detected",
          detail: `Dropping a column (\`${clean}\`) can break running app instances during zero-downtime deploys.`,
          remediation:
            "Stop reading/writing the column in application code first, deploy, then drop the column in a follow-up migration.",
        });
      }

      if (/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(clean)) {
        findings.push({
          id: "sql-disable-rls",
          severity: "critical",
          category: "db-rls",
          file: file.filename,
          line: lineNumber,
          title: "Row-Level Security explicitly disabled",
          detail: `\`${clean}\` disables RLS protection and exposes rows according to role GRANTs.`,
          remediation:
            "Keep RLS enabled (`ENABLE ROW LEVEL SECURITY`) and scope access via explicit policies.",
        });
      }

      if (
        /\bCREATE\s+(?:UNIQUE\s+)?INDEX\b/i.test(clean) &&
        !/\bCONCURRENTLY\b/i.test(clean) &&
        !/\bIF\s+NOT\s+EXISTS\b.*\bCONCURRENTLY\b/i.test(clean)
      ) {
        findings.push({
          id: "sql-index-lock",
          severity: "warning",
          category: "db-migration",
          file: file.filename,
          line: lineNumber,
          title: "Blocking CREATE INDEX without CONCURRENTLY",
          detail: `\`${clean}\` acquires a write-blocking SHARE lock on production tables during index build.`,
          remediation: "Use `CREATE INDEX CONCURRENTLY ...` outside a transaction block.",
        });
      }

      if (
        /\bADD\s+(?:COLUMN\s+)?(?!CONSTRAINT\b)\w+\b.*\bNOT\s+NULL\b/i.test(clean) &&
        !/\bIS\s+NOT\s+NULL\b/i.test(clean) &&
        !/\bDEFAULT\b/i.test(clean)
      ) {
        findings.push({
          id: "sql-not-null-no-default",
          severity: "high",
          category: "db-migration",
          file: file.filename,
          line: lineNumber,
          title: "ADD COLUMN ... NOT NULL without DEFAULT",
          detail: `\`${clean}\` fails immediately on non-empty tables and locks the table during rewrite.`,
          remediation:
            "Add the column as nullable (or with a constant DEFAULT), backfill, then add a NOT NULL check constraint.",
        });
      }

      if (
        /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+ALL\s+TABLES\s+IN\s+SCHEMA\s+public\s+TO\b[\s\S]*\b(?:anon|PUBLIC)\b/i.test(
          clean,
        ) ||
        /\bGRANT\s+(?:ALL(?:\s+PRIVILEGES)?|INSERT|UPDATE|DELETE)\b[\s\S]*?\bON\s+(?:TABLE\s+)?(?:public\.)?[\w."]+\s+TO\b[\s\S]*\b(?:anon|PUBLIC)\b/i.test(
          clean,
        )
      ) {
        findings.push({
          id: "sql-excessive-grant-anon",
          severity: "critical",
          category: "db-security",
          file: file.filename,
          line: lineNumber,
          title: "Excessive GRANT to `anon`/`PUBLIC` detected",
          detail: `\`${clean}\` grants broad or write privileges to unauthenticated \`anon\` / \`PUBLIC\` roles.`,
          remediation:
            "Follow least-privilege GRANTs: revoke write/bulk privileges from `anon` and `PUBLIC`.",
        });
      } else if (
        /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\s+ALL\s+TABLES\s+IN\s+SCHEMA\s+public\s+TO\b[\s\S]*\bauthenticated\b/i.test(
          clean,
        )
      ) {
        findings.push({
          id: "sql-excessive-grant-all",
          severity: "high",
          category: "db-security",
          file: file.filename,
          line: lineNumber,
          title: "Broad `GRANT ALL ON ALL TABLES IN SCHEMA public` to `authenticated`",
          detail: `\`${clean}\` grants blanket DML/DDL-adjacent privileges across every table in \`public\`.`,
          remediation: "Grant explicit per-table privileges only where needed.",
        });
      }
    }

    // Multi-line check for permissive RLS policies: CREATE POLICY ... USING (true) / WITH CHECK (true)
    const policyBlocks = fullText.matchAll(
      /CREATE\s+POLICY\s+["']?([^"'\n]+)["']?\s+ON\s+([\w."]+)[\s\S]*?(?:;|$)/gi,
    );
    for (const match of policyBlocks) {
      const statement = match[0];
      const policyName = match[1]?.trim() ?? "unnamed";
      const tableName = match[2]?.trim() ?? "unknown";
      const matchIndex = match.index ?? 0;
      const line = fullText.slice(0, matchIndex).split(/\r?\n/).length;

      const hasTrueClause = /\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(statement);
      const targetsPublicOrAnon =
        /\bTO\s+(?:PUBLIC|anon)\b/i.test(statement) || !/\bTO\s+/i.test(statement);

      if (hasTrueClause && targetsPublicOrAnon) {
        findings.push({
          id: "sql-permissive-rls-policy",
          severity: "critical",
          category: "db-rls",
          file: file.filename,
          line,
          title: `Overly permissive RLS policy "${policyName}" on ${tableName}`,
          detail:
            "Policy uses `USING (true)` or `WITH CHECK (true)` for `anon`/`PUBLIC` (or omits `TO authenticated`), allowing unrestricted access.",
          remediation: `Restrict the policy to authenticated owners, e.g. \`TO authenticated USING ((SELECT auth.uid()) = user_id)\`.`,
        });
      } else if (hasTrueClause) {
        findings.push({
          id: "sql-permissive-rls-authenticated",
          severity: "high",
          category: "db-rls",
          file: file.filename,
          line,
          title: `Unscoped RLS policy "${policyName}" on ${tableName} allows cross-tenant access`,
          detail:
            "Policy uses `USING (true)` / `WITH CHECK (true)`, allowing any authenticated user to access every tenant's rows.",
          remediation: `Scope the policy with \`(SELECT auth.uid()) = user_id\` (or tenant membership check).`,
        });
      }
    }
  }

  return findings;
}
