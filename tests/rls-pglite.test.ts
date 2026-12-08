import { describe, expect, it } from "vitest";
import { analyzeRlsWithPglite } from "../src/analyzers/rls-pglite.js";

describe("analyzeRlsWithPglite", () => {
  it("detects RLS disabled and proves anon CRUD + cross-tenant leaks", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_invoices.sql",
        sql: `
          CREATE TABLE public.invoices (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            amount integer NOT NULL
          );
        `,
      },
    ]);

    expect(res.verifiedTables).toContain("invoices");
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain("pglite-rls-disabled");
    expect(ids).toContain("pglite-anon-data-leak");
    expect(ids).toContain("pglite-anon-write-leak");
    expect(ids).toContain("pglite-cross-tenant-leak");
  });

  it("proves cross-tenant leak when RLS is enabled with permissive USING (true)", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_notes.sql",
        sql: `
          CREATE TABLE public.notes (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL,
            body text NOT NULL
          );
          ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "allow_all_auth" ON public.notes FOR SELECT TO authenticated USING (true);
        `,
      },
    ]);

    const ids = res.findings.map((f) => f.id);
    expect(ids).not.toContain("pglite-rls-disabled");
    expect(ids).not.toContain("pglite-anon-data-leak");
    expect(ids).toContain("pglite-cross-tenant-leak");
  });

  it("catches anon INSERT/UPDATE/DELETE even when SELECT is properly scoped", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_orders.sql",
        sql: `
          CREATE TABLE public.orders (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            total integer NOT NULL
          );
          ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "auth_select" ON public.orders FOR SELECT TO authenticated
            USING ((SELECT auth.uid()) = user_id);
          CREATE POLICY "oops_anon_insert" ON public.orders FOR INSERT TO anon WITH CHECK (true);
        `,
      },
    ]);

    const writeLeaks = res.findings.filter((f) => f.id === "pglite-anon-write-leak");
    expect(writeLeaks.length).toBeGreaterThanOrEqual(1);
    expect(writeLeaks.some((f) => f.title.includes("INSERT"))).toBe(true);
  });

  it("catches blind cross-tenant UPDATE & DELETE even when SELECT is properly scoped", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_comments_blind_write.sql",
        sql: `
          CREATE TABLE public.comments (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            body text NOT NULL
          );
          ALTER TABLE public.comments ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "auth_read" ON public.comments FOR SELECT TO authenticated
            USING ((SELECT auth.uid()) = user_id);
          CREATE POLICY "open_update" ON public.comments FOR UPDATE TO authenticated
            USING (true) WITH CHECK (true);
          CREATE POLICY "open_delete" ON public.comments FOR DELETE TO authenticated
            USING (true);
        `,
      },
    ]);

    const crossTenant = res.findings.filter((f) => f.id === "pglite-cross-tenant-leak");
    expect(crossTenant.some((f) => f.title.includes("Cross-Tenant UPDATE Leak"))).toBe(true);
    expect(crossTenant.some((f) => f.title.includes("Cross-Tenant DELETE Leak"))).toBe(true);
    expect(crossTenant.some((f) => f.title.includes("Cross-Tenant SELECT Leak"))).toBe(false);
  });

  it("passes when RLS is properly scoped with (SELECT auth.uid()) = user_id", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_todos.sql",
        sql: `
          CREATE EXTENSION IF NOT EXISTS "pgcrypto";
          CREATE EXTENSION IF NOT EXISTS pg_net;
          CREATE TABLE public.todos (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            title text NOT NULL
          );
          ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "owner_only"
          ON public.todos
          FOR ALL
          TO authenticated
          USING ((SELECT auth.uid()) = user_id)
          WITH CHECK ((SELECT auth.uid()) = user_id);
        `,
      },
    ]);

    expect(res.verifiedTables).toEqual(["todos"]);
    expect(res.skippedExtensions).toEqual(["pg_net", "pgcrypto"]);
    expect(res.findings).toEqual([]);
  });

  it("applies multiple migrations in order with ENUMs, composite PK, FKs, views (security_invoker), and storage.objects", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/002_items_and_storage.sql",
        sql: `
          CREATE TABLE a_items (
            workspace_id uuid NOT NULL REFERENCES z_workspaces(id),
            item_code varchar(3) NOT NULL,
            user_id uuid NOT NULL REFERENCES auth.users(id),
            status item_status NOT NULL,
            PRIMARY KEY (workspace_id, item_code)
          );
          ALTER TABLE a_items ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "a_items_owner" ON a_items
            FOR ALL TO authenticated
            USING ((SELECT auth.uid()) = user_id)
            WITH CHECK ((SELECT auth.uid()) = user_id);

          CREATE OR REPLACE VIEW public.item_summary
          WITH (security_invoker = true) AS
            SELECT workspace_id, item_code, status FROM public.a_items;

          CREATE POLICY "user_avatar_access" ON storage.objects
            FOR SELECT TO authenticated
            USING (bucket_id = 'avatars' AND (storage.foldername(name))[1] = auth.uid()::text);
        `,
      },
      {
        filename: "supabase/migrations/001_workspaces.sql",
        sql: `
          CREATE TYPE item_status AS ENUM ('draft', 'published');

          CREATE TABLE z_workspaces (
            id uuid PRIMARY KEY DEFAULT uuid_generate_v4(),
            owner_id uuid NOT NULL REFERENCES auth.users(id),
            name text NOT NULL
          );
          ALTER TABLE z_workspaces ENABLE ROW LEVEL SECURITY;

          CREATE OR REPLACE FUNCTION public.is_workspace_owner(ws_id uuid)
          RETURNS boolean
          LANGUAGE sql
          SECURITY DEFINER
          SET search_path = public
          AS $$
            SELECT EXISTS (
              SELECT 1 FROM public.z_workspaces WHERE id = ws_id AND owner_id = auth.uid()
            );
          $$;
          REVOKE EXECUTE ON FUNCTION public.is_workspace_owner(uuid) FROM PUBLIC, anon;
          GRANT EXECUTE ON FUNCTION public.is_workspace_owner(uuid) TO authenticated;

          CREATE POLICY "ws_owner" ON z_workspaces
            FOR ALL TO authenticated
            USING (public.is_workspace_owner(id))
            WITH CHECK ((SELECT auth.uid()) = owner_id);
        `,
      },
    ]);

    expect(res.verifiedTables).toEqual(["z_workspaces", "a_items"]);
    expect(res.findings).toEqual([]);
  });

  it("detects SECURITY DEFINER views without security_invoker and anon-executable SECURITY DEFINER functions", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_views_and_fns.sql",
        sql: `
          CREATE TABLE public.secrets (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL,
            label text NOT NULL
          );
          ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "secrets_owner" ON public.secrets FOR ALL TO authenticated
            USING ((SELECT auth.uid()) = user_id);

          CREATE OR REPLACE VIEW public.leaky_secrets_view AS
            SELECT id, label FROM public.secrets;

          CREATE OR REPLACE FUNCTION public.dump_count()
          RETURNS bigint
          LANGUAGE sql
          SECURITY DEFINER
          AS $$ SELECT count(*) FROM public.secrets; $$;
        `,
      },
    ]);

    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain("pglite-security-definer-view");
    expect(ids).toContain("pglite-security-definer-anon-exec");
  });

  it("classifies pure public lookup tables as non-blocking REVIEW and honors allowedPublicTables", async () => {
    const migrations = [
      {
        filename: "supabase/migrations/001_plans.sql",
        sql: `
          CREATE TABLE public.plans (
            id text PRIMARY KEY,
            name text NOT NULL,
            price_cents integer NOT NULL
          );
          ALTER TABLE public.plans ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "plans_public_read" ON public.plans FOR SELECT TO anon USING (true);
        `,
      },
    ];

    const reviewRes = await analyzeRlsWithPglite(migrations);
    expect(reviewRes.findings).toHaveLength(1);
    expect(reviewRes.findings[0]?.id).toBe("pglite-public-table-review");
    expect(reviewRes.findings[0]?.severity).toBe("warning");

    const allowedRes = await analyzeRlsWithPglite(migrations, {
      allowedPublicTables: ["plans"],
    });
    expect(allowedRes.findings).toEqual([]);
  });

  it("downgrades untouched legacy table findings via PR diff ratchet", async () => {
    const res = await analyzeRlsWithPglite(
      [
        {
          filename: "supabase/migrations/001_legacy.sql",
          sql: `CREATE TABLE public.legacy_users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL);`,
        },
        {
          filename: "supabase/migrations/002_todos.sql",
          sql: `
            CREATE TABLE public.todos (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL);
            ALTER TABLE public.todos ENABLE ROW LEVEL SECURITY;
            CREATE POLICY "todos_owner" ON public.todos FOR ALL TO authenticated USING ((SELECT auth.uid()) = user_id);
          `,
        },
      ],
      { changedTables: ["todos"] },
    );

    expect(res.findings.length).toBeGreaterThan(0);
    expect(res.findings.every((f) => f.severity === "warning")).toBe(true);
    expect(res.findings.some((f) => f.title.startsWith("[Pre-existing]"))).toBe(true);
  });

  it("blocks dangerous COPY PROGRAM SQL and fails open on hard worker timeout", async () => {
    const dangerousRes = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_danger.sql",
        sql: `COPY public.users FROM PROGRAM 'cat /etc/passwd';`,
      },
    ]);
    expect(dangerousRes.findings[0]?.id).toBe("pglite-dangerous-sql");
    expect(dangerousRes.findings[0]?.severity).toBe("critical");

    const timeoutRes = await analyzeRlsWithPglite(
      [
        {
          filename: "supabase/migrations/001_slow.sql",
          sql: `SELECT pg_sleep(5);`,
        },
      ],
      { timeoutMs: 600 },
    );
    expect(timeoutRes.timedOut).toBe(true);
    expect(timeoutRes.findings[0]?.id).toBe("pglite-timeout");
    expect(timeoutRes.findings[0]?.severity).toBe("warning");
  });

  it("handles pgvector, citext, and HNSW indexes cleanly while catching RLS leaks", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "apps/web/supabase/migrations/001_rag.sql",
        sql: `
          CREATE EXTENSION IF NOT EXISTS vector;
          CREATE EXTENSION IF NOT EXISTS citext;
          CREATE TABLE public.documents (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL,
            author_email citext NOT NULL,
            embedding vector(1536) NOT NULL
          );
          CREATE INDEX documents_embedding_idx
            ON public.documents USING hnsw (embedding vector_cosine_ops);
        `,
      },
    ]);

    expect(res.engineWarnings).toEqual([]);
    expect(res.verifiedTables).toContain("documents");
    expect(res.skippedExtensions).toEqual(["citext", "vector"]);
    expect(res.findings.some((f) => f.id === "pglite-rls-disabled")).toBe(true);
    expect(res.findings.some((f) => f.id === "pglite-anon-data-leak")).toBe(true);
  });

  it("handles real-world Prisma camelCase owners, email CHECKs, status IN checks, and Drizzle enums", async () => {
    const prismaRes = await analyzeRlsWithPglite([
      {
        filename: "prisma/migrations/001_invoice/migration.sql",
        sql: `
          CREATE TABLE "Invoice" (
            "id" TEXT NOT NULL,
            "userId" TEXT NOT NULL,
            "amountCents" INTEGER NOT NULL,
            CONSTRAINT "Invoice_pkey" PRIMARY KEY ("id")
          );
          ALTER TABLE "Invoice" ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "allow_auth" ON "Invoice" FOR SELECT TO authenticated USING (true);
        `,
      },
    ]);
    expect(prismaRes.verifiedTables).toContain("Invoice");
    expect(
      prismaRes.findings.some(
        (f) => f.id === "pglite-cross-tenant-leak" && f.title.includes("SELECT"),
      ),
    ).toBe(true);

    const checkConstraintRes = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/002_subscriptions.sql",
        sql: `
          CREATE EXTENSION IF NOT EXISTS "pg_trgm";
          CREATE TABLE public.subscriptions (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            email text NOT NULL CHECK (email LIKE '%@%'),
            status text NOT NULL CHECK (status IN ('trialing', 'active', 'canceled')),
            price_cents integer NOT NULL CHECK (price_cents >= 100)
          );
          ALTER PUBLICATION supabase_realtime ADD TABLE public.subscriptions;
          ALTER TABLE public.subscriptions ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "bad_all" ON public.subscriptions FOR ALL TO authenticated USING (true) WITH CHECK (true);
        `,
      },
    ]);
    expect(checkConstraintRes.verifiedTables).toContain("subscriptions");
    const subCrossTenant = checkConstraintRes.findings.filter(
      (f) => f.id === "pglite-cross-tenant-leak",
    );
    expect(subCrossTenant.some((f) => f.title.includes("SELECT"))).toBe(true);
    expect(subCrossTenant.some((f) => f.title.includes("UPDATE"))).toBe(true);
    expect(subCrossTenant.some((f) => f.title.includes("DELETE"))).toBe(true);

    const drizzleRes = await analyzeRlsWithPglite([
      {
        filename: "drizzle/0001_init.sql",
        sql: `
          DO $$ BEGIN
           CREATE TYPE "public"."role_enum" AS ENUM('owner', 'member');
          EXCEPTION
           WHEN duplicate_object THEN null;
          END $$;
          --> statement-breakpoint
          CREATE TABLE IF NOT EXISTS "organizations" (
            "id" serial PRIMARY KEY NOT NULL,
            "name" text NOT NULL
          );
          --> statement-breakpoint
          CREATE TABLE IF NOT EXISTS "org_members" (
            "id" serial PRIMARY KEY NOT NULL,
            "org_id" integer NOT NULL REFERENCES "organizations"("id"),
            "user_id" uuid NOT NULL REFERENCES auth.users(id),
            "role" "role_enum" DEFAULT 'member' NOT NULL
          );
        `,
      },
    ]);
    expect(drizzleRes.verifiedTables).toEqual(["organizations", "org_members"]);
    expect(drizzleRes.findings.some((f) => f.id === "pglite-rls-disabled")).toBe(true);
    expect(drizzleRes.findings.some((f) => f.id === "pglite-anon-data-leak")).toBe(true);
  });

  it("catches USING (auth.uid() IS NOT NULL) cross-tenant leaks and emits an accurate Access Matrix", async () => {
    const res = await analyzeRlsWithPglite([
      {
        filename: "supabase/migrations/001_advisor_bypass.sql",
        sql: `
          CREATE TABLE public.invoices (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id uuid NOT NULL REFERENCES auth.users(id),
            amount_cents integer NOT NULL
          );
          ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "auth_only" ON public.invoices
            FOR ALL TO authenticated
            USING (auth.uid() IS NOT NULL)
            WITH CHECK (auth.uid() IS NOT NULL);
        `,
      },
    ]);

    expect(res.verifiedTables).toEqual(["invoices"]);
    expect(res.unverifiedTables).toEqual([]);
    expect(res.accessMatrix).toEqual([
      {
        table: "invoices",
        rlsEnabled: true,
        seeded: true,
        anon: { select: "ok", insert: "ok", update: "ok", delete: "ok" },
        otherUser: { select: "leak", update: "leak", delete: "leak" },
      },
    ]);
    const ids = res.findings.map((f) => f.id);
    expect(ids).toContain("pglite-cross-tenant-leak");
    expect(ids).not.toContain("pglite-anon-data-leak");
  });
});
