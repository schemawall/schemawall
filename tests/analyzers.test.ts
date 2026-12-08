import { describe, expect, it } from "vitest";
import { analyzeAntiBypass, extractChangedSqlObjects } from "../src/analyzers/anti-bypass.js";
import { analyzeSqlStatic } from "../src/analyzers/sql-static.js";

describe("static SQL and anti-bypass analyzers", () => {
  it("flags destructive SQL, non-concurrent indexes, NOT NULL without DEFAULT, excessive GRANTs, and USING (true)", () => {
    const findings = analyzeSqlStatic([
      {
        filename: "supabase/migrations/002_bad.sql",
        patch: [
          "@@ -1,0 +1,7 @@",
          "+DROP TABLE public.old_logs;",
          "+CREATE INDEX idx_users_email ON public.users(email);",
          "+ALTER TABLE public.users ADD COLUMN org_id uuid NOT NULL;",
          "+GRANT ALL ON ALL TABLES IN SCHEMA public TO anon;",
          "+GRANT ALL ON ALL TABLES IN SCHEMA public TO authenticated;",
          "+CREATE POLICY \"open\" ON public.users FOR SELECT USING (true);",
        ].join("\n"),
      },
    ]);

    const ids = findings.map((f) => f.id);
    expect(ids).toContain("sql-drop-table");
    expect(ids).toContain("sql-index-lock");
    expect(ids).toContain("sql-not-null-no-default");
    expect(ids).toContain("sql-excessive-grant-anon");
    expect(ids).toContain("sql-excessive-grant-all");
    expect(ids).toContain("sql-permissive-rls-policy");
  });

  it("ignores SQL patterns inside line and block comments", () => {
    const findings = analyzeSqlStatic([
      {
        filename: "supabase/migrations/003_comments.sql",
        content: `
          -- DROP TABLE public.users;
          /*
            TRUNCATE public.orders;
            GRANT ALL ON ALL TABLES IN SCHEMA public TO anon;
            CREATE POLICY "bad" ON public.orders FOR SELECT USING (true);
            ALTER TABLE public.orders DISABLE ROW LEVEL SECURITY;
          */
          CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_user ON public.orders (user_id);
        `,
      },
    ]);

    expect(findings).toEqual([]);
  });

  it("flags CI continue-on-error tampering and inline SQL ignore directives", () => {
    const findings = analyzeAntiBypass([
      {
        filename: ".github/workflows/ci.yml",
        patch: "@@ -10,0 +11,1 @@\n+        continue-on-error: true",
      },
      {
        filename: "supabase/migrations/002_skip.sql",
        patch: "@@ -1,0 +1,2 @@\n+-- schemawall-ignore\n+SELECT 1;",
      },
    ]);

    const ids = findings.map((f) => f.id);
    expect(ids).toContain("anti-bypass-workflow-continue");
    expect(ids).toContain("anti-bypass-sql-ignore");
  });

  it("avoids false positives for workflow comments and SQL string literals", () => {
    const findings = analyzeAntiBypass([
      {
        filename: ".github/workflows/ci.yml",
        content: [
          "jobs:",
          "  test:",
          "    # continue-on-error: true",
          "    continue-on-error: false",
        ].join("\n"),
      },
      {
        filename: "supabase/migrations/004_seed.sql",
        content: `INSERT INTO public.docs (body) VALUES ('-- schemawall-ignore is ignored inside string literals');`,
      },
    ]);

    expect(findings).toEqual([]);
  });

  it("extracts changed SQL table/view names for PR diff ratchet", () => {
    const objects = extractChangedSqlObjects([
      {
        filename: "supabase/migrations/005_feature.sql",
        content: `
          CREATE TABLE public.projects (id uuid PRIMARY KEY);
          CREATE OR REPLACE VIEW public.project_cards WITH (security_invoker = true) AS SELECT id FROM public.projects;
        `,
      },
    ]);
    expect(objects).toEqual(["projects", "project_cards"]);
  });

  it("avoids false positive on ADD CONSTRAINT ... CHECK (col IS NOT NULL)", () => {
    const findings = analyzeSqlStatic([
      {
        filename: "supabase/migrations/006_safe_not_null.sql",
        content: `
          ALTER TABLE public.users ADD CONSTRAINT users_email_not_null CHECK (email IS NOT NULL) NOT VALID;
        `,
      },
    ]);
    expect(findings.some((f) => f.id === "sql-not-null-no-default")).toBe(false);
  });
});
