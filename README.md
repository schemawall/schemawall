# SchemaWall (MIT OSS Action & CLI)

**RLS enabled ≠ RLS working.**

Deterministic RLS attack probes and Access Matrix verification for Supabase & Postgres PRs — executed inside an isolated in-memory Postgres (`@electric-sql/pglite`) with zero Docker, zero external LLM calls, and zero data egress.

```text
$ npx schemawall --matrix .
SchemaWall replayed 4 migration file(s) in 380 ms (in-memory PGlite, offline)

table        rls  | anon                  | other user (User B)
                  | SEL   INS   UPD   DEL   | SEL   UPD   DEL
----------------------------------------------------------------
invoices     on   | ok    ok    ok    ok    | LEAK  LEAK  LEAK
comments     on   | ok    LEAK  ok    ok    | ok    LEAK  ok
todos        on   | ok    ok    ok    ok    | ok    ok    ok

Summary: 5 blocking finding(s), 0 review notice(s), 1 table(s) isolated
Proof:   PGlite Proven Cross-Tenant SELECT Leak on `public.invoices`
```

---

## Why Static Linters & Diff Reviews Miss Real RLS Leaks

1. **`USING (auth.uid() IS NOT NULL)`** passes "RLS enabled + policy exists" checks while letting any logged-in user (User B) read, update, and delete User A's rows.
2. **Blind `UPDATE` / `DELETE` holes** stay hidden when test queries use `RETURNING 1`, because PostgreSQL evaluates the strict `SELECT` policy on `RETURNING`. SchemaWall runs blind writes with no `RETURNING`.
3. **OR-merged historical policies** (`USING (true)` from a migration 6 months ago) neutralize a strict policy added in today's PR — something diff-only human or LLM reviewers miss.

---

## GitHub Action Quick Start (Zero Data Egress)

```yaml
name: SchemaWall Postgres Gate
on: [pull_request]

jobs:
  rls-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: schemawall/schemawall@v0.3
        with:
          path: .
```

## Local CLI (`--matrix`, `--json`, `--report`)

```bash
pnpm install
pnpm run build
pnpm run scan -- --matrix tests/fixtures/vulnerable-pr   # exits 1 (blocked)
pnpm run scan -- --matrix tests/fixtures/safe-pr         # exits 0 (passed)
pnpm run scan -- --json .                                # machine-readable JSON for AI agents
pnpm run scan -- --report .                              # Markdown Tenant Isolation Audit Report
```

### Use with AI Coding Agents (`CLAUDE.md` / `AGENTS.md` / `.cursorrules`)

```markdown
After writing or editing SQL in `supabase/migrations`, `prisma/migrations`, or `drizzle`:
run `npx schemawall --json .` (or `pnpm run scan -- --json .`) and fix any `anon` or
cross-tenant `authenticated` leaks before opening a pull request.
```

---

## Free to Find. Pay to Enforce. Pay More to Prove.

Both the **MIT OSS Action / CLI** and the **Hosted GitHub App** run the **identical full detection engine**:

| Capability | MIT OSS Action & CLI | Hosted GitHub App ([schemawall.dev](https://schemawall.dev)) |
| :--- | :---: | :---: |
| Isolated in-memory PGlite worker (`env: {}`, 8s timeout) | ✅ | ✅ |
| Full `anon` CRUD (`SELECT` / `INSERT` / `UPDATE` / `DELETE`) probes | ✅ | ✅ |
| Cross-tenant User B (`auth.uid()`) CRUD isolation probes | ✅ | ✅ |
| `SECURITY DEFINER` view/RPC, over-`GRANT` & DDL checks | ✅ | ✅ |
| Zero data egress (runs locally / in your runner) | ✅ | Migration SQL only |
| External Required Status Check (PR diffs can't edit CI YAML) | — | ✅ |
| PR diff ratchet (block only newly introduced regressions) | — | ✅ |
| Admin `/schemawall allow-public` comment approvals | — | ✅ |
| Audit-ready Tenant Isolation Reports & approval trail | — | Assurance tier |

- **Live no-signup playground:** https://schemawall.dev/#playground
- **Hosted GitHub App:** Public repos free forever · Private repos get **30 days OR 10 SQL PRs** (whichever comes later), then flat $49/mo Team or $149/mo Assurance.
- **Need a point-in-time RLS Isolation Audit?** https://schemawall.dev/audit (EN) / https://schemawall.dev/ja (JP)
