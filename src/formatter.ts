import type { AnalysisResult, Finding, Severity } from "./types.js";

export const SCHEMAWALL_COMMENT_MARKER = "<!-- schemawall-report -->";

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "🔴 CRITICAL (BLOCK)",
  high: "🟠 HIGH (BLOCK)",
  warning: "🟡 REVIEW",
};

function formatFinding(f: Finding): string {
  const location = f.line ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
  const lines = [
    `#### ${SEVERITY_BADGE[f.severity]} — ${f.title}`,
    `- **Location:** ${location} (\`${f.category}\`)`,
    `- **Evidence:** ${f.detail}`,
  ];
  if (f.remediation) lines.push(`- **Fix:** ${f.remediation}`);
  return lines.join("\n");
}

export function formatCliReport(result: AnalysisResult): string {
  const statusBadge = result.blocked
    ? "🚨 **BLOCKED** — Merge prevented by SchemaWall OSS Core"
    : "✅ **PASSED** — No blocking RLS leaks or destructive DDL detected";

  const lines: string[] = [
    SCHEMAWALL_COMMENT_MARKER,
    `### ${statusBadge}`,
    "",
    `| Critical | High | Review | Ephemeral Postgres Tables Verified | Duration |`,
    `| :---: | :---: | :---: | :---: | :---: |`,
    `| **${result.summary.critical}** | **${result.summary.high}** | **${result.summary.warning}** | ${result.pgliteVerifiedTables.length} | ${result.executionMs} ms |`,
    "",
  ];

  if (result.pgliteVerifiedTables.length > 0) {
    lines.push(
      `> Isolated PGlite verified \`anon\` SELECT isolation against: ${result.pgliteVerifiedTables.map((t) => `\`public.${t}\``).join(", ")}`,
      "",
    );
  }

  if (result.pgliteSkippedExtensions.length > 0) {
    lines.push(
      `> **Skipped extensions in ephemeral sandbox:** ${result.pgliteSkippedExtensions.map((e) => `\`${e}\``).join(", ")}`,
      "",
    );
  }

  if (result.findings.length > 0) {
    lines.push("### Findings", "");
    for (const finding of result.findings) {
      lines.push(formatFinding(finding), "");
    }
  } else {
    lines.push("All migrations, anon SELECT checks, and DDL safety rules passed.", "");
  }

  lines.push(
    "---",
    "Want full CRUD write probes, cross-tenant checks, `SECURITY DEFINER` inspection & tamper-proof external PR blocking? Try SchemaWall Hosted App free for 14 days → https://schemawall.dev",
  );

  return lines.join("\n");
}
