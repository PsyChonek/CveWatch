# CveWatch

CVE alerts for the software you run, delivered to Slack, Discord, Microsoft Teams, Telegram or any HTTPS webhook. Live at https://cve.vazac.dev.

You describe your stack as rules (keywords, vendor and product, package and ecosystem, GitHub repository) and add filters (minimum CVSS, EPSS, known-exploited only, exclusions). CveWatch checks new and updated CVE records every five minutes and sends a message when one matches. When CISA adds a CVE you match to the Known Exploited Vulnerabilities catalog, you get a second alert. For watched GitHub repositories it also posts new releases, since a fix often ships before its CVE is published.

## Data sources

| Source | What it adds | Refresh |
| --- | --- | --- |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Every published CVE record, CNA and ADP data | 5 min |
| [GitHub Advisory Database](https://github.com/advisories) (CC BY 4.0) | Package names and ecosystems | 10 min |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation, due dates, ransomware use | hourly |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit probability | daily |
| GitHub release feeds | New releases of watched repositories | 10 min |
| [Named Vulnerabilities Dataset](https://github.com/mayur-esh/named-vulnerabilities), PenTestIT.com (CC BY-SA 4.0) | Names like Log4Shell or NemesIIS for search and titles; aliases listed together are split into separate names | hourly |

## Development

Requirements: Node 24, pnpm 11, Docker.

```bash
pnpm install
pnpm db:up               # Postgres 17 on 127.0.0.1:5433
cp .env.example .env     # then fill NUXT_APP_SECRET and NUXT_ENCRYPTION_KEY (openssl rand -base64 32)
pnpm dev
```

Sign in locally with `http://localhost:3000/auth/dev?name=alice` (dev builds only). The first boot backfills `NUXT_BACKFILL_DAYS` days of CVE records.

The admin page at `/app/admin` (system facts, usage per user, API calls, task runs and errors, database sizes, run a task now) is open to the accounts listed in `NUXT_ADMIN_USERS` as `provider:providerId`. The example `.env` lists `dev:admin`, so `/auth/dev?name=admin` gets in.

| Command | What it runs |
| --- | --- |
| `pnpm check` | lint, typecheck, unit tests (the release gate) |
| `pnpm test:db` | two-account authorization test against a running dev server (`CVEWATCH_TEST_URL`; add `CVEWATCH_TEST_ADMIN=admin` to cover the admin login) |
| `pnpm build` | production build to `.output/` |
| `pnpm db:generate` | new SQL migration from `server/database/schema.ts` |
| `pnpm deploy:patch` | release: gate, tag, push, follow the deploy |

## Deployment

A `v*` tag builds a multi-arch image (`ghcr.io/psychonek/cvewatch`), publishes `deploy/` to the server over SSH and restarts the Compose stack, then waits until `/health` reports the new version. See [AGENTS.md](AGENTS.md) for server setup, secrets and rollback.

## License

Code: MIT. Advisory data keeps its upstream license; GitHub Advisory Database content is CC BY 4.0.
