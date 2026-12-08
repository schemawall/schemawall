import type { AccessCellState, AccessMatrixRow, AnalysisResult, Finding, Severity } from "./types.js";

export const SCHEMAWALL_COMMENT_MARKER = "<!-- schemawall-report -->";

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "🔴 CRITICAL (BLOCK)",
  high: "🟠 HIGH (BLOCK)",
  warning: "🟡 REVIEW",
};

const MATRIX_CELL_MD: Record<AccessCellState, string> = {
  leak: "🔴 LEAK",
  ok: "✅ ok",
  review: "🟡 REVIEW",
  "n/a": "—",
  unverified: "⚠️ unverified",
};

const MATRIX_CELL_CLI: Record<AccessCellState, string> = {
  leak: "LEAK",
  ok: "ok",
  review: "REV",
  "n/a": "-",
  unverified: "UNV",
};

function quotePgIdent(ident: string): string {
  return `"${ident.replace(/"/g, '""')}"`;
}

function extractPublicObjectName(title: string): string | undefined {
  const match = /`public\.([^`]+)`/.exec(title);
  return match?.[1]?.trim() || undefined;
}

function buildQuickFixSql(findings: Finding[]): string[] {
  const statements = new Set<string>();
  for (const f of findings) {
    if (f.severity === "warning") continue;
    const objName = extractPublicObjectName(f.title);
    if (!objName) continue;
    const quoted = `public.${quotePgIdent(objName)}`;

    if (f.id === "pglite-rls-disabled") {
      statements.add(`ALTER TABLE ${quoted} ENABLE ROW LEVEL SECURITY;`);
      statements.add(`REVOKE INSERT, UPDATE, DELETE ON TABLE ${quoted} FROM anon;`);
    } else if (f.id === "pglite-anon-write-leak") {
      statements.add(`REVOKE INSERT, UPDATE, DELETE ON TABLE ${quoted} FROM anon;`);
    } else if (f.id === "pglite-security-definer-view") {
      statements.add(`ALTER VIEW ${quoted} SET (security_invoker = true);`);
    }
  }
  return Array.from(statements);
}

function formatFinding(f: Finding): string {
  const location = f.line ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
  const lines = [
    `#### ${SEVERITY_BADGE[f.severity]} — ${f.title}`,
    `- **Location:** ${location} (\`${f.category}\`)`,
    `- **Evidence:** ${f.detail}`,
  ];
  if (f.remediation) {
    lines.push(`- **Fix:** ${f.remediation}`);
  }
  return lines.join("\n");
}

/**
 * Renders the executed Access Matrix (`table × role × CRUD`) as a GitHub-flavored Markdown table.
 */
export function renderAccessMatrixMarkdown(rows: AccessMatrixRow[]): string[] {
  if (rows.length === 0) return [];
  const lines = [
    "#### Executed Access Matrix",
    "",
    "| Table | RLS | anon SEL | anon INS | anon UPD | anon DEL | User B SEL | User B UPD | User B DEL |",
    "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
  ];
  for (const row of rows) {
    const rlsLabel = row.rlsEnabled ? "on" : "OFF";
    lines.push(
      `| \`public.${row.table}\` | ${rlsLabel} | ${MATRIX_CELL_MD[row.anon.select]} | ${MATRIX_CELL_MD[row.anon.insert]} | ${MATRIX_CELL_MD[row.anon.update]} | ${MATRIX_CELL_MD[row.anon.delete]} | ${MATRIX_CELL_MD[row.otherUser.select]} | ${MATRIX_CELL_MD[row.otherUser.update]} | ${MATRIX_CELL_MD[row.otherUser.delete]} |`,
    );
  }
  return lines;
}

/**
 * Renders a concise terminal-friendly ASCII Access Matrix for `npx schemawall --matrix`.
 */
export function formatCliMatrixOutput(result: AnalysisResult, migrationCount: number): string {
  const lines: string[] = [
    `SchemaWall replayed ${migrationCount} migration file(s) in ${result.executionMs} ms (in-memory PGlite, offline)`,
    "",
  ];

  const rows = result.accessMatrix ?? [];
  if (rows.length > 0) {
    const tableWidth = Math.max(12, ...rows.map((r) => r.table.length + 2));
    const pad = (val: string, width = 6): string => val.padEnd(width, " ");
    lines.push(
      `${"table".padEnd(tableWidth)} ${"rls".padEnd(4)} | ${"anon".padEnd(23)} | ${"other user (User B)".padEnd(17)}`,
    );
    lines.push(
      `${"".padEnd(tableWidth)} ${"".padEnd(4)} | ${pad("SEL", 5)} ${pad("INS", 5)} ${pad("UPD", 5)} ${pad("DEL", 5)} | ${pad("SEL", 5)} ${pad("UPD", 5)} ${pad("DEL", 5)}`,
    );
    lines.push("-".repeat(tableWidth + 52));
    for (const r of rows) {
      lines.push(
        `${r.table.padEnd(tableWidth)} ${(r.rlsEnabled ? "on" : "OFF").padEnd(4)} | ${pad(MATRIX_CELL_CLI[r.anon.select], 5)} ${pad(MATRIX_CELL_CLI[r.anon.insert], 5)} ${pad(MATRIX_CELL_CLI[r.anon.update], 5)} ${pad(MATRIX_CELL_CLI[r.anon.delete], 5)} | ${pad(MATRIX_CELL_CLI[r.otherUser.select], 5)} ${pad(MATRIX_CELL_CLI[r.otherUser.update], 5)} ${pad(MATRIX_CELL_CLI[r.otherUser.delete], 5)}`,
      );
    }
    lines.push("");
  }

  const leakCount = result.summary.critical + result.summary.high;
  const unverified = result.pgliteUnverifiedTables ?? [];
  const isolatedCount = rows.filter(
    (r) =>
      r.seeded &&
      r.anon.select === "ok" &&
      r.anon.insert === "ok" &&
      r.anon.update === "ok" &&
      r.anon.delete === "ok" &&
      r.otherUser.select !== "leak" &&
      r.otherUser.update !== "leak" &&
      r.otherUser.delete !== "leak",
  ).length;

  lines.push(
    `Summary: ${leakCount} blocking finding(s), ${result.summary.warning} review notice(s), ${isolatedCount} table(s) isolated${unverified.length > 0 ? `, ${unverified.length} unverified (${unverified.join(", ")})` : ""}`,
  );

  const firstProof = result.findings.find((f) => f.severity !== "warning");
  if (firstProof) {
    lines.push(`Proof:   ${firstProof.title} — ${firstProof.detail}`);
    if (firstProof.remediation) {
      lines.push(`Fix:     ${firstProof.remediation}`);
    }
  } else {
    lines.push("Status:  PASSED — no blocking RLS leaks, dangerous DDL, or gate tampering detected.");
  }

  lines.push("Next:    Enforce this check on every PR outside your repo -> https://schemawall.dev");
  return lines.join("\n");
}

/**
 * Renders a shareable Markdown Tenant Isolation Audit Report for customer/compliance sharing (`--report`).
 */
export function formatAuditReport(
  result: AnalysisResult,
  meta: { repoName?: string; commitSha?: string } = {},
): string {
  const generatedAt = new Date().toISOString();
  const repoLabel = meta.repoName ?? "local-repository";
  const commitLabel = meta.commitSha ?? "working-tree";
  const unverified = result.pgliteUnverifiedTables ?? [];

  const lines: string[] = [
    "# SchemaWall Tenant Isolation & RLS Verification Report",
    "",
    `- **Generated:** \`${generatedAt}\``,
    `- **Target:** \`${repoLabel}\` (\`${commitLabel}\`)`,
    `- **Engine:** Ephemeral in-memory PostgreSQL (\`@electric-sql/pglite\`, zero LLM calls, deterministic)`,
    `- **Verdict:** ${result.blocked ? "🚨 **FAIL (Leaks / Hazards Detected)**" : "✅ **PASS (No Blocking Leaks Detected)**"}`,
    `- **Scope Verified:** ${result.pgliteVerifiedTables.length} table(s) seeded & probed in ${result.executionMs} ms`,
    "",
    "| Critical | High | Review | Verified Tables | Unverified Tables |",
    "| :---: | :---: | :---: | :---: | :---: |",
    `| **${result.summary.critical}** | **${result.summary.high}** | **${result.summary.warning}** | ${result.pgliteVerifiedTables.length} | ${unverified.length} |`,
    "",
  ];

  if (result.accessMatrix && result.accessMatrix.length > 0) {
    lines.push(...renderAccessMatrixMarkdown(result.accessMatrix), "");
  }

  lines.push("## Unverified Scope & Assumptions", "");
  if (unverified.length > 0) {
    lines.push(
      `- **Tables not seeded (unverified by CRUD probes):** ${unverified.map((t) => `\`public.${t}\``).join(", ")}`,
    );
  } else {
    lines.push("- All discovered `public` tables were seeded and probed.");
  }
  if (result.pgliteSkippedExtensions.length > 0) {
    lines.push(
      `- **Extensions skipped/shimmed in PGlite:** ${result.pgliteSkippedExtensions.map((e) => `\`${e}\``).join(", ")}`,
    );
  }
  lines.push(
    "- **Boundary note:** Cross-tenant User B probes assume ownership columns (`user_id`, `owner_id`, `author_id`, `account_id`, `member_id`, `tenant_id`, `org_id`, `organization_id`, `workspace_id`, or `auth.users` FKs). Tables using indirect membership joins require explicit tenant-boundary verification.",
    "",
  );

  if (result.findings.length > 0) {
    lines.push("## Detailed Findings & Remediation", "");
    for (const finding of result.findings) {
      lines.push(formatFinding(finding), "");
    }
  } else {
    lines.push("## Detailed Findings", "", "No blocking leaks or migration hazards were detected.", "");
  }

  return lines.join("\n");
}

/**
 * Renders an idempotent Markdown report suitable for GitHub PR comments and CLI output.
 */
export function formatPrComment(
  result: AnalysisResult,
  upgradeUrl?: string,
  trialEndsAt?: string,
  trialExpiredBanner?: string,
): string {
  const statusBadge = trialExpiredBanner
    ? result.blocked
      ? "⚠️ **FIND MODE (NON-BLOCKING)** — Leaks detected, but private trial ended"
      : "✅ **PASSED (FIND MODE)** — No blocking RLS leaks or dangerous DDL detected"
    : result.blocked
      ? "🚨 **BLOCKED** — Merge prevented by SchemaWall Postgres Gate"
      : "✅ **PASSED** — No blocking RLS leaks, dangerous DDL, or gate tampering detected";

  const lines: string[] = [
    SCHEMAWALL_COMMENT_MARKER,
    `### ${statusBadge}`,
    "",
    ...(trialExpiredBanner ? [trialExpiredBanner, ""] : []),
    `| Critical | High | Review | Ephemeral Postgres Tables Verified | Duration |`,
    `| :---: | :---: | :---: | :---: | :---: |`,
    `| **${result.summary.critical}** | **${result.summary.high}** | **${result.summary.warning}** | ${result.pgliteVerifiedTables.length} | ${result.executionMs} ms |`,
    "",
  ];

  if (result.accessMatrix && result.accessMatrix.length > 0) {
    lines.push(...renderAccessMatrixMarkdown(result.accessMatrix), "");
  } else if (result.pgliteVerifiedTables.length > 0) {
    lines.push(
      `> Isolated in-memory PGlite tested \`anon\` (SELECT/INSERT/UPDATE/DELETE) & cross-tenant \`authenticated\` CRUD against: ${result.pgliteVerifiedTables.map((t) => `\`public.${t}\``).join(", ")}`,
      "",
    );
  }

  if (result.pgliteUnverifiedTables && result.pgliteUnverifiedTables.length > 0) {
    lines.push(
      `> **Unverified tables (could not seed synthetic row):** ${result.pgliteUnverifiedTables.map((t) => `\`public.${t}\``).join(", ")}`,
      "",
    );
  }

  if (result.pgliteSkippedExtensions.length > 0) {
    lines.push(
      `> **Skipped extensions in ephemeral sandbox:** ${result.pgliteSkippedExtensions.map((e) => `\`${e}\``).join(", ")}`,
      "",
    );
  }

  if (result.pgliteEngineWarnings.length > 0) {
    lines.push(
      `> **Sandbox fail-open notice:** ${result.pgliteEngineWarnings[0]}`,
      "",
    );
  }

  if (result.findings.length > 0) {
    lines.push("### Findings", "");
    for (const finding of result.findings) {
      lines.push(formatFinding(finding), "");
    }
  } else {
    lines.push("All migrations, CRUD RLS isolation probes, role GRANTs, and workflow checks passed.", "");
  }

  const quickFixSql = result.blocked ? buildQuickFixSql(result.findings) : [];
  if (quickFixSql.length > 0) {
    lines.push(
      "<details>",
      "<summary>⚡ Copy-paste SQL quick-fix starter</summary>",
      "",
      "```sql",
      ...quickFixSql,
      "```",
      "",
      "</details>",
      "",
    );
  }

  if (upgradeUrl && !trialExpiredBanner) {
    const trialNote = trialEndsAt
      ? `Private repo trial (30 days or 10 SQL PRs) active through \`${trialEndsAt.slice(0, 10)}\`.`
      : "Running on a private repo?";
    lines.push(
      "---",
      `${trialNote} [Upgrade to SchemaWall Team ($49/mo · Enforce) or Assurance ($149/mo · Prove)](${upgradeUrl})`,
    );
  }

  return lines.join("\n");
}
