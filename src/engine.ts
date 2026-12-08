import { analyzeAntiBypass } from "./analyzers/anti-bypass.js";
import { analyzeRlsWithPglite } from "./analyzers/rls-pglite.js";
import { analyzeSqlStatic } from "./analyzers/sql-static.js";
import type { AnalysisInput, AnalysisResult, Finding, Severity } from "./types.js";

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  warning: 2,
};

function normalizeTableRef(raw: string): string {
  return raw.trim().replace(/^public\./i, "").replace(/"/g, "").toLowerCase();
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.id}:${f.file}:${f.line ?? 0}:${f.title}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(f);
    }
  }
  return out.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

function reconcileStaticWithPglite(
  staticFindings: Finding[],
  pgliteFindings: Finding[],
  verifiedTables: string[],
  allowedPublicTables?: string[],
): Finding[] {
  const verifiedSet = new Set(verifiedTables.map(normalizeTableRef));
  const allowedSet = new Set((allowedPublicTables ?? []).map(normalizeTableRef));

  const reviewTables = new Set<string>();
  const criticalAnonLeakTables = new Set<string>();
  for (const f of pgliteFindings) {
    const match = /`public\.([^`]+)`/.exec(f.title);
    const tbl = match?.[1] ? normalizeTableRef(match[1]) : undefined;
    if (!tbl) continue;
    if (f.id === "pglite-public-table-review") {
      reviewTables.add(tbl);
    } else if (f.id === "pglite-anon-data-leak" || f.id === "pglite-anon-write-leak") {
      criticalAnonLeakTables.add(tbl);
    }
  }

  return staticFindings.filter((f) => {
    if (f.id !== "sql-permissive-rls-policy") {
      return true;
    }
    const onMatch = /\bon\s+([^\s]+)$/i.exec(f.title);
    const tbl = onMatch?.[1] ? normalizeTableRef(onMatch[1]) : undefined;
    if (!tbl) return true;

    if (allowedSet.has(tbl)) {
      return false;
    }

    // If PGlite verified this table as a pure public lookup table (no ownership/PII, no write leak),
    // avoid blocking on the static `USING (true)` check; the non-blocking PGlite REVIEW warning remains.
    if (verifiedSet.has(tbl) && reviewTables.has(tbl) && !criticalAnonLeakTables.has(tbl)) {
      return false;
    }

    return true;
  });
}

/**
 * Runs all SchemaWall analyzers (static SQL, isolated PGlite CRUD RLS penetration tests,
 * and anti-bypass checks) and returns a consolidated verdict.
 */
export async function runSchemaWallAnalysis(input: AnalysisInput): Promise<AnalysisResult> {
  const startedAt = performance.now();

  const rawStaticSqlFindings = analyzeSqlStatic(input.prFiles);
  const antiBypassFindings = analyzeAntiBypass(input.prFiles);
  const pgliteResult = await analyzeRlsWithPglite(input.migrations, {
    timeoutMs: input.pgliteTimeoutMs,
    changedTables: input.changedTables,
    allowedPublicTables: input.allowedPublicTables,
  });

  const staticSqlFindings = reconcileStaticWithPglite(
    rawStaticSqlFindings,
    pgliteResult.findings,
    pgliteResult.verifiedTables,
    input.allowedPublicTables,
  );

  const findings = deduplicateFindings([
    ...pgliteResult.findings,
    ...staticSqlFindings,
    ...antiBypassFindings,
  ]);

  let critical = 0;
  let high = 0;
  let warning = 0;
  for (const f of findings) {
    if (f.severity === "critical") critical += 1;
    else if (f.severity === "high") high += 1;
    else warning += 1;
  }

  const executionMs = Math.round(performance.now() - startedAt);
  const blocked = critical > 0 || high > 0;

  return {
    blocked,
    summary: {
      critical,
      high,
      warning,
      total: findings.length,
    },
    findings,
    executionMs,
    pgliteVerifiedTables: pgliteResult.verifiedTables,
    pgliteUnverifiedTables: pgliteResult.unverifiedTables,
    accessMatrix: pgliteResult.accessMatrix,
    pgliteSkippedExtensions: pgliteResult.skippedExtensions,
    pgliteEngineWarnings: pgliteResult.engineWarnings,
    pgliteTimedOut: pgliteResult.timedOut,
  };
}
