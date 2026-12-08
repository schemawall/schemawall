import type { Finding, PrFileInput } from "../types.js";
import { extractTargetLines } from "./diff-utils.js";

const WORKFLOW_FILE_RE = /^\.github\/workflows\/.+\.(?:ya?ml)$/i;
const SQL_FILE_RE = /\.sql$/i;

function extractSqlCommentText(line: string): string {
  let commentOut = "";
  let i = 0;
  let inSingleQuote = false;

  while (i < line.length) {
    const ch = line[i]!;
    const next = line[i + 1];

    if (inSingleQuote) {
      if (ch === "'" && next === "'") {
        i += 2;
        continue;
      }
      if (ch === "'") inSingleQuote = false;
      i += 1;
      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;
      i += 1;
      continue;
    }

    if (ch === "-" && next === "-") {
      commentOut += line.slice(i);
      break;
    }

    if (ch === "/" && next === "*") {
      const endIdx = line.indexOf("*/", i + 2);
      if (endIdx === -1) {
        commentOut += line.slice(i);
        break;
      }
      commentOut += ` ${line.slice(i, endIdx + 2)}`;
      i = endIdx + 2;
      continue;
    }

    i += 1;
  }

  return commentOut;
}

/**
 * Extracts table and view identifiers touched in SQL PR files for PR diff ratchet scoping.
 */
export function extractChangedSqlObjects(prFiles: PrFileInput[]): string[] {
  const names = new Set<string>();
  const objectRe =
    /\b(?:CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW)|ALTER\s+(?:TABLE|VIEW)|DROP\s+(?:TABLE|VIEW)|CREATE\s+POLICY\s+["']?[^"'\n]+["']?\s+ON|GRANT\s+[\s\S]{1,80}?\s+ON\s+(?:TABLE\s+)?)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(?:public\.)?("[^"]+"|[a-zA-Z_][a-zA-Z0-9_]*)/gi;

  for (const file of prFiles) {
    if (!SQL_FILE_RE.test(file.filename)) continue;
    const text = file.content ?? extractTargetLines(file).map((l) => l.text).join("\n");
    for (const match of text.matchAll(objectRe)) {
      const raw = match[1]?.replace(/"/g, "").trim().toLowerCase();
      if (raw && raw !== "all") {
        names.add(raw);
      }
    }
  }

  return Array.from(names);
}

/**
 * Self-defense anti-bypass analyzer: catches CI workflow tampering (`continue-on-error: true`)
 * and inline SQL suppression comments (`-- schemawall-ignore`, `-- squawk-ignore`) added in PRs.
 */
export function analyzeAntiBypass(prFiles: PrFileInput[]): Finding[] {
  const findings: Finding[] = [];

  for (const file of prFiles) {
    const lines = extractTargetLines(file);

    if (WORKFLOW_FILE_RE.test(file.filename)) {
      for (const { lineNumber, text } of lines) {
        const withoutComment = text.replace(/#.*$/, "");
        if (/^\s*(?:-\s*)?continue-on-error\s*:\s*true\b/i.test(withoutComment)) {
          findings.push({
            id: "anti-bypass-workflow-continue",
            severity: "high",
            category: "anti-bypass",
            file: file.filename,
            line: lineNumber,
            title: "CI workflow tampering: `continue-on-error: true` added",
            detail: "Adding `continue-on-error: true` silently ignores failing CI steps.",
            remediation: "Remove `continue-on-error: true` so failures block merges as intended.",
          });
        }
      }
      continue;
    }

    if (!SQL_FILE_RE.test(file.filename)) {
      continue;
    }

    for (const { lineNumber, text } of lines) {
      const commentText = extractSqlCommentText(text);
      if (
        /(?:--|\/\*)\s*(?:schemawall-ignore|schemawall-disable|squawk-ignore)\b/i.test(commentText)
      ) {
        findings.push({
          id: "anti-bypass-sql-ignore",
          severity: "high",
          category: "anti-bypass",
          file: file.filename,
          line: lineNumber,
          title: "Unauthorized inline SQL gate bypass directive detected",
          detail: `Matched \`${text.trim().slice(0, 120)}\`. Inline SQL comments cannot disable SchemaWall.`,
          remediation:
            "Remove the inline ignore directive. For intentionally public lookup tables, a repo Admin must comment `/schemawall allow-public public.<table>` on the PR.",
        });
      }
    }
  }

  return findings;
}
