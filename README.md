# SchemaWall (OSS Action & CLI Core)

**Stop RLS leaks and destructive migrations before merge.**

Real RLS intrusion tests and DDL safety gates for Postgres and Supabase PRs—verified inside an isolated PGlite chamber with zero Docker and zero code egress.

## GitHub Action Quick Start

```yaml
name: SchemaWall Postgres Gate
on: [pull_request]

jobs:
  rls-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: schemawall/schemawall@v0.2
        with:
          path: .
```

## Local CLI Usage

```bash
pnpm install
pnpm run scan -- tests/fixtures/vulnerable-pr   # exits 1 (blocked)
pnpm run scan -- tests/fixtures/safe-pr         # exits 0 (passed)
```

---

## OSS Action Core vs. SchemaWall Hosted App

| Capability | OSS Action / CLI (MIT) | SchemaWall Hosted App ([schemawall.dev](https://schemawall.dev)) |
| :--- | :---: | :---: |
| Isolated in-memory PGlite worker (`env: {}`, 8s timeout) | ✅ | ✅ |
| RLS disabled & `anon` `SELECT` leak detection | ✅ | ✅ |
| Destructive DDL & lock hazard guard (`DROP TABLE`, `TRUNCATE`, non-`CONCURRENTLY` index, `USING (true)`) | ✅ | ✅ |
| Zero code egress (runs inside your runner) | ✅ | Migration-only fetch, zero storage |
| `anon` `INSERT` / `UPDATE` / `DELETE` CRUD write probes | — | ✅ |
| Cross-tenant `authenticated` (User B) CRUD isolation probes | — | ✅ |
| `SECURITY DEFINER` view/function & over-`GRANT` inspection | — | ✅ |
| Tamper-proof external PR check (cannot be edited in PR diff) | — | ✅ |
| PR diff ratchet + Admin `/schemawall allow-public` approvals | — | ✅ |

Want full CRUD write probes, cross-tenant checks, `SECURITY DEFINER` inspection & tamper-proof external PR blocking?  
👉 **[Try SchemaWall Hosted App free for 14 days on Private repos (Public repos free forever) → https://schemawall.dev](https://schemawall.dev)**
