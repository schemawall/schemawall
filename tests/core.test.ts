import path from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeRlsWithPglite } from "../src/analyzers/rls-pglite.js";
import { runCli } from "../src/cli.js";
import { runSchemaWallCoreAnalysis } from "../src/engine.js";
import { formatCliReport } from "../src/formatter.js";

describe("SchemaWall OSS Core", () => {
  it("blocks vulnerable-pr fixture and passes safe-pr fixture", async () => {
    expect(await runCli(path.resolve("tests/fixtures/vulnerable-pr"))).toBe(1);
    expect(await runCli(path.resolve("tests/fixtures/safe-pr"))).toBe(0);
  });

  it("detects RLS disabled and anon SELECT leaks while classifying lookup tables as non-blocking REVIEW", async () => {
    const leak = await analyzeRlsWithPglite([
      {
        filename: "001_invoices.sql",
        sql: `CREATE TABLE public.invoices (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL, amount int NOT NULL);`,
      },
    ]);
    expect(leak.findings.map((f) => f.id)).toContain("pglite-rls-disabled");
    expect(leak.findings.map((f) => f.id)).toContain("pglite-anon-data-leak");

    const plansSql = `
      CREATE TABLE public.plans (id text PRIMARY KEY, name text NOT NULL, price_cents integer NOT NULL);
      ALTER TABLE public.plans ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "plans_read" ON public.plans FOR SELECT TO anon USING (true);
    `;
    const core = await runSchemaWallCoreAnalysis({
      prFiles: [{ filename: "001_plans.sql", content: plansSql }],
      migrations: [{ filename: "001_plans.sql", sql: plansSql }],
    });
    expect(core.blocked).toBe(false);
    expect(core.findings[0]?.id).toBe("pglite-public-table-review");
    expect(formatCliReport(core)).toContain("https://schemawall.dev");
  });
});
