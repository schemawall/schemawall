#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { runSchemaWallCoreAnalysis } from "./engine.js";
import { formatCliReport } from "./formatter.js";
import type { PrFileInput, SqlMigrationFile } from "./types.js";

const IGNORED_DIRS = new Set(["node_modules", ".git", "dist", "coverage"]);

function walkSqlFiles(rootDir: string): string[] {
  const collected: string[] = [];

  function walk(current: string): void {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile() && /\.sql$/i.test(entry.name)) {
        collected.push(fullPath);
      }
    }
  }

  walk(rootDir);
  return collected.sort();
}

export async function runCli(targetDirArg?: string): Promise<number> {
  const targetDir = path.resolve(targetDirArg ?? ".");
  if (!fs.existsSync(targetDir)) {
    console.error(`Directory not found: ${targetDir}`);
    return 2;
  }

  const files = walkSqlFiles(targetDir);
  const prFiles: PrFileInput[] = [];
  const migrations: SqlMigrationFile[] = [];

  for (const fullPath of files) {
    const relPath = path.relative(targetDir, fullPath).split(path.sep).join("/");
    const sql = fs.readFileSync(fullPath, "utf8");
    prFiles.push({ filename: relPath, content: sql });
    migrations.push({ filename: relPath, sql });
  }

  const result = await runSchemaWallCoreAnalysis({ prFiles, migrations });
  console.log(formatCliReport(result));
  return result.blocked ? 1 : 0;
}

const isCliEntry = process.argv[1]?.endsWith("cli.ts") || process.argv[1]?.endsWith("cli.js");
if (isCliEntry) {
  const targetArg = process.argv.slice(2).find((arg) => arg !== "--");
  runCli(targetArg)
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err);
      process.exit(2);
    });
}
