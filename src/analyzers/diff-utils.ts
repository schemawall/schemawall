import type { Finding, PrFileInput } from "../types.js";

/**
 * Extracts added lines from a unified diff patch, or returns all lines with line numbers
 * when scanning a full file without a patch.
 */
export function extractTargetLines(
  file: PrFileInput,
): Array<{ lineNumber: number; text: string }> {
  if (file.patch) {
    const lines = file.patch.split(/\r?\n/);
    const result: Array<{ lineNumber: number; text: string }> = [];
    let currentNewLine = 0;

    for (const raw of lines) {
      const hunkMatch = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
      if (hunkMatch?.[1]) {
        currentNewLine = Number.parseInt(hunkMatch[1], 10) - 1;
        continue;
      }
      if (raw.startsWith("+++") || raw.startsWith("---")) {
        continue;
      }
      if (raw.startsWith("+")) {
        currentNewLine += 1;
        result.push({ lineNumber: currentNewLine, text: raw.slice(1) });
      } else if (!raw.startsWith("-")) {
        currentNewLine += 1;
      }
    }
    return result;
  }

  if (file.content) {
    return file.content.split(/\r?\n/).map((text, idx) => ({
      lineNumber: idx + 1,
      text,
    }));
  }

  return [];
}
