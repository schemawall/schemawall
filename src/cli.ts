#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runSchemaWallAnalysis } from "./engine.js";
import { formatAuditReport, formatCliMatrixOutput, formatPrComment } from "./formatter.js";
import type { PrFileInput, SqlMigrationFile } from "./types.js";

const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".next", ".turbo"]);
const SCAN_EXTENSIONS = new Set([".sql", ".yml", ".yaml"]);

export type CliOutputFormat = "markdown" | "matrix" | "json" | "report";

export interface CliOptions {
  format?: CliOutputFormat;
}

function walkDirectory(rootDir: string): string[] {
  const collected: string[] = [];

  function walk(current: string): void {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (SCAN_EXTENSIONS.has(ext)) {
          collected.push(fullPath);
        }
      }
    }
  }

  walk(rootDir);
  return collected.sort();
}

function printCliHelp(): void {
  console.log(`SchemaWall — Deterministic Postgres & Supabase RLS Penetration Gate

Usage:
  schemawall [path] [--matrix | --json | --report | --format=<mode>]

Options:
  [path]              Directory to scan for SQL migrations & workflows (default: .)
  --matrix            Print compact Access Matrix + proof summary for terminal use
  --json              Emit machine-readable JSON (for AI agents & CI pipelines)
  --report            Emit shareable Markdown Tenant Isolation Audit Report
  --format=<mode>     One of: markdown (default), matrix, json, report
  -h, --help          Show this help message

Exit codes:
  0  Passed (no critical/high findings)
  1  Blocked (critical or high RLS/DDL/anti-bypass findings)
  2  Invalid directory or runtime error`);
}

export function parseCliArgs(argv: string[]): {
  help: boolean;
  targetDir?: string;
  format: CliOutputFormat;
} {
  let help = false;
  let targetDir: string | undefined;
  let format: CliOutputFormat = "markdown";

  for (const arg of argv) {
    if (arg === "--") continue;
    if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--json") {
      format = "json";
    } else if (arg === "--matrix") {
      format = "matrix";
    } else if (arg === "--report") {
      format = "report";
    } else if (arg.startsWith("--format=")) {
      const val = arg.slice("--format=".length).trim().toLowerCase();
      if (val === "markdown" || val === "matrix" || val === "json" || val === "report") {
        format = val;
      }
    } else if (!arg.startsWith("-")) {
      targetDir = arg;
    }
  }

  return { help, targetDir, format };
}

export async function runCli(targetDirArg?: string, options: CliOptions = {}): Promise<number> {
  const targetDir = path.resolve(targetDirArg ?? ".");
  if (!fs.existsSync(targetDir)) {
    console.error(`Directory not found: ${targetDir}`);
    return 2;
  }

  const files = walkDirectory(targetDir);
  const prFiles: PrFileInput[] = [];
  const migrations: SqlMigrationFile[] = [];

  for (const fullPath of files) {
    const relPath = path.relative(targetDir, fullPath).split(path.sep).join("/");
    const content = fs.readFileSync(fullPath, "utf8");
    prFiles.push({ filename: relPath, content });
    if (/\.sql$/i.test(relPath)) {
      migrations.push({ filename: relPath, sql: content });
    }
  }

  const result = await runSchemaWallAnalysis({
    prFiles,
    migrations,
    upgradeUrl: process.env.POLAR_TEAM_CHECKOUT_URL ?? process.env.POLAR_CHECKOUT_URL,
  });

  const format = options.format ?? "markdown";
  if (format === "json") {
    console.log(
      JSON.stringify(
        {
          blocked: result.blocked,
          summary: result.summary,
          executionMs: result.executionMs,
          verifiedTables: result.pgliteVerifiedTables,
          unverifiedTables: result.pgliteUnverifiedTables ?? [],
          skippedExtensions: result.pgliteSkippedExtensions,
          accessMatrix: result.accessMatrix ?? [],
          findings: result.findings,
        },
        null,
        2,
      ),
    );
  } else if (format === "matrix") {
    console.log(formatCliMatrixOutput(result, migrations.length));
  } else if (format === "report") {
    console.log(
      formatAuditReport(result, {
        repoName: path.basename(targetDir),
      }),
    );
  } else {
    console.log(
      formatPrComment(
        result,
        process.env.POLAR_TEAM_CHECKOUT_URL ?? process.env.POLAR_CHECKOUT_URL,
      ),
    );
  }

  return result.blocked ? 1 : 0;
}

const resolvedEntryPath = (() => {
  const arg = process.argv[1];
  if (!arg) return "";
  try {
    return fs.realpathSync(arg);
  } catch {
    return arg;
  }
})();
const isCliEntry =
  resolvedEntryPath.endsWith("cli.ts") ||
  resolvedEntryPath.endsWith("cli.js") ||
  path.basename(resolvedEntryPath) === "schemawall";
if (isCliEntry) {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (parsed.help) {
    printCliHelp();
    process.exit(0);
  }
  runCli(parsed.targetDir, { format: parsed.format })
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err);
      process.exit(2);
    });
}
