# CveWatch - agent guide

Public repository (PsyChonek/CveWatch). Nuxt 4 app plus Postgres, deployed with Docker Compose on the Oracle VM at https://cve.vazac.dev.

## Rules

- Public repo: CI and deploy run on GitHub-hosted runners only. Never add a self-hosted runner label to a workflow here.
- No secrets in the repo, ever. Local `.env` holds dev placeholders only; production values live in Bitwarden (`CVEWATCH__*`) and in `/opt/cvewatch/.env` on the server.
- Never surface numeric ids in URLs. Watches, channels and alerts use UUIDs; CVEs use their CVE/GHSA id.
- Every API route that touches user data goes through `requireUserId` and `ownedWatch`/`ownedChannel` (404 for anything not owned). `tests/db/authz.test.ts` proves it; extend it for every new owned resource.
- Admin routes (`server/api/admin/**`) start with `requireAdmin`, which checks `NUXT_ADMIN_USERS` (`provider:providerId`, e.g. `github:123456`) on every request and answers 404 to everyone else. The session `admin` flag only shows the nav link. Extend the admin block in `tests/db/authz.test.ts` for every new admin route.
- Outbound requests to user-supplied URLs go through `server/utils/safe-http.ts` (https only, no private addresses, no redirects).
- All user-facing text comes from `i18n/locales/en.json` and `cs.json`; add keys to both.
- Schema changes: edit `server/database/schema.ts`, run `pnpm db:generate`, review the SQL, commit it. Migrations apply on boot. Destructive changes go expand then contract across two releases.
- `unimport` is pinned to 7.0.3 in `pnpm-workspace.yaml`: 7.1/7.2 break Nuxt 4.7.1 global components (`failed to find "LazyIcon"`). Remove the override once Nuxt ships a compatible pin and `pnpm build` passes without it.

## Checks

| When | Run |
| --- | --- |
| During work | `pnpm lint:fix`, `pnpm typecheck`, the touched unit test file |
| Before a release | `pnpm check`, `pnpm build`, and `pnpm test:db` against `pnpm dev` |

Do not run `nuxt typecheck` while `pnpm dev` is running: it regenerates `.nuxt` under the dev server.

## Jobs

Nitro scheduled tasks (`nuxt.config.ts`) run inside the app container: CVE List delta every 5 min, GHSA and release feeds every 10 min, KEV and vulnerability names (Named Vulnerabilities Dataset, CC BY-SA 4.0, credited in the footer) hourly, EPSS daily, digests and the stale-source check every 15 min, weekly heartbeat, nightly prune. `NUXT_JOBS_ENABLED=false` turns them off. Source state is in the `sources` table and on `/status`. Every task run goes through `runJob`, which writes `job_runs` (the admin task log, 30 days). API traffic is counted per normalized route and hour in `api_usage` and per user and day in `user_api_usage` (90 days), flushed once a minute by `server/plugins/usage.ts`.

## Release and deploy

`pnpm deploy:patch|minor|major` runs `scripts/release.mjs`: gate, bump, tag, two pushes, then follows `.github/workflows/deploy.yml` (gate, amd64 and arm64 image builds, multi-arch tag, SSH deploy, `/health` version check). Check it with `node scripts/release.mjs patch --dry-run`, never through `pnpm run`.

Repository secrets the deploy needs (environment `production`):

| Secret | Value |
| --- | --- |
| `DEPLOY_HOST` | Oracle VM address |
| `DEPLOY_USER` | user that owns `/opt/cvewatch` and is in the `docker` group |
| `DEPLOY_SSH_KEY` | private key for that user, used only for this deploy |
| `DEPLOY_KNOWN_HOSTS` | `ssh-keyscan` line for the host |

One-time server setup: create `/opt/cvewatch` owned by the deploy user, put `.env` there (template: `deploy/.env.example`, including `NUXT_ADMIN_USERS`), add the nginx vhost for `cve.vazac.dev` proxying to `127.0.0.1:$CVEWATCH_PORT` with a certbot certificate, and add the backup cron line from `deploy/backup.sh`.

Rollback: on the server, `cd /opt/cvewatch && IMAGE_TAG=v<previous> docker compose up -d`. Images for every tag stay in GHCR. Do not roll back across a destructive migration.

## Backups

`deploy/backup.sh` writes a nightly `pg_dump -Fc` to `/opt/cvewatch/backups` and keeps 14 days. A local restore drill of the dump format passed on 2026-12-16 (every table count matched). Production is not covered until the cron runs on the server, the dumps are copied off the host, and a restore from a production dump has been tested. Write the date here when that happens.
