# CVEWatch - agent guide

Public repository (PsyChonek/CveWatch). Nuxt 4 app plus Postgres, deployed with Docker Compose on the Oracle VM at https://cve.vazac.dev.

This file is the single instruction file for people and coding agents. `CLAUDE.md` only imports it, so put new rules here, never in `CLAUDE.md`. `README.md` is the public overview, `CONTRIBUTING.md` the contributor workflow; keep facts in one place and link to it.

## Stack

Nuxt 4 (Vue 3, Nitro) with Nuxt UI 4 and Tailwind 4, `@nuxtjs/i18n` (en default, cs), `nuxt-auth-utils` (12-word passphrase accounts, optional GitHub OAuth, sealed cookie sessions), `nuxt-security` (CSP, headers, rate limits). Postgres 17 through Drizzle ORM and the `postgres` driver. zod 4 for every input. Vitest for tests. Node 24, pnpm 11.

## Where things are

| Path | What |
| --- | --- |
| `app/pages/` | Public pages (`/`, `/cve`, `/cve/[id]`, `/kev`, `/stats`, `/status`, `/guide`, legal) and the signed-in app under `/app/**` |
| `app/components/`, `app/composables/` | UI building blocks; `WatchEditor.vue` is the watch form, with `ChannelRouteEditor.vue` (route and message text per linked channel) and `ConditionRows.vue` (condition rows driven by `fieldSpecs`) |
| `server/api/` | JSON API for the app (internal, may change). Team resources: `watches`, `channels`, `tokens`, `alerts` (only the verdict feedback); `teams` (settings, members, invites), `invites` (preview and accept a link), `account`; admin under `admin/` |
| `server/api/v1/` | The stable public API for bearer tokens (CVEs, KEV, watches, channels, alerts, usage, `openapi.json`). Thin handlers over `server/utils/watch-api.ts` and `cve-feed.ts`, shared with the internal routes |
| `server/routes/` | OAuth and dev login, `/health`, `sitemap.xml`, `robots.txt` |
| `server/tasks/` | Nitro scheduled tasks: `ingest/*`, `dispatch/*`, `triage/*` (`insight`, `alerts`), `health/check`, `maintenance/prune` |
| `server/utils/sources/` | One module per upstream feed (CVE List, GHSA, KEV, EPSS, releases, names) |
| `server/utils/matcher.ts` | Watch rules against a CVE: whole-term keywords, CPE vendor and product, packages |
| `shared/conditions.ts` | Condition engine: ANDed `{ field, op, value }` over a fixed field set, missing data passes. Watch filters are converted to conditions; channel routes reuse it |
| `shared/versions.ts`, `shared/version-schemes.ts` | Version ranges and per-ecosystem comparators for version-aware rules. Anything unknown, unparseable or unsupported must answer "unknown", which alerts. That includes a version the user lists when it is partial (`24` is not 24.0.0; `isExactVersion` says how many numbers each ecosystem needs) or floating (`latest`, `24.x`, `^1.2`; validation refuses those) |
| `server/utils/dispatch.ts`, `channels.ts` | Turning matches into deliveries and sending them per channel type. Deliveries and digests are filtered by each channel's route; every formatter keeps one alert inside its service's message limit. A new alert is planned by `planNewAlert` (`shared/triage.ts`) from the watch's `ai_triage` mode and the verdict; `alert-delivery.ts` writes its deliveries and `triage.ts` resolves the ones held for the relevance check (see Rules) |
| `shared/routes.ts`, `shared/template.ts` | Channel routes (`watch_channels.conditions`, run through the condition engine; on a release alert only `kind` applies, a stored route that no longer validates sends everything; `match` is `all` (default) or `any` and says whether every condition or one of them must hold, a condition on missing data counts as met either way) and message templates (`{{placeholders}}` from a fixed list, no code, escaped per channel type) |
| `shared/profile.ts` | Exposure profile of a watch (`watches.profile`): the controlled vocabulary of facts (`profileFacts`, the source of the later MCP `profile_schema`), `storedProfile`, `mergeProfile`, module matching through `shared/aliases.ts` |
| `shared/insight.ts`, `server/utils/insight.ts` | LLM insight of a CVE, once per CVE and shared (`cve_insights`): the fixed form and its validation, the prompt with the CVE text in a delimited data block, `ensureInsight`, the `triage:insight` run with its caps |
| `shared/verdict.ts` | `computeVerdict`: relevant, unsure or not relevant per watch and CVE, by fixed rules over the insight and the profile, no model call; `watches.ai_triage` holds the mode (`off`, `label`, `downgrade`, `suppress`). The verdict, its rule, reason, facts and the user's right or wrong feedback are stored on the alert (`alerts.verdict*`, `triage_status`, `feedback`) |
| `server/utils/crypto.ts` | AES-256-GCM for channel secrets at rest (`NUXT_ENCRYPTION_KEY`) |
| `server/utils/auth.ts`, `tokens.ts`, `token-write.ts`, `api-v1.ts` | `requireUserId` (session, or bearer on `/api/v1` and `/mcp`), `requireTeam` (the team of the request and the caller's role in it), `requireScope`, token hashing and storage, `requireApi` for v1 handlers |
| `shared/teams.ts`, `server/utils/teams.ts`, `app/composables/useTeam.ts`, `app/plugins/team.ts` | Teams: roles and what each may do (`can`, `canAssign`, `canRemove`), team lifecycle, members, ownership transfer and invite links; the client side keeps the tab's team and sends it as the `x-cvewatch-team` header |
| `server/utils/entitlements.ts`, `fair-use.ts`, `shared/entitlements.ts`, `shared/rate-limit.ts` | Plan limits (`entitlements(userId)`, `teamEntitlements(teamId)` from the owner's plan), the per-team burst bucket and daily counters, `RateLimit-*` headers |
| `server/routes/mcp.ts`, `server/utils/mcp.ts`, `shared/mcp.ts` | The MCP endpoint: the route, the per-request server and tool handlers, and the table of tools (description, scope, fair-use class, zod input) plus the compact output shapes |
| `shared/openapi.ts`, `shared/api-auth.ts` | The OpenAPI 3.1 document built from the zod schemas, and the token format and scope helpers |
| `server/database/` | `schema.ts` and generated SQL migrations |
| `shared/` | Code used by app and server: types, zod schemas (`validation.ts`), CVSS, search and filter parsing, vendor aliases |
| `i18n/locales/` | `en.json`, `cs.json` |
| `skills/cvewatch-stack/`, `.claude-plugin/`, `examples/` | The agent skill (`SKILL.md` plus inventory, exposure and REST notes), published as a Claude Code plugin marketplace, and the CI sync example |
| `tests/unit/`, `tests/db/` | Unit tests; the two-account authorization test (`authz.test.ts`) and the team roles and invites test (`teams.test.ts`) against a running dev server |
| `deploy/`, `scripts/` | Production compose, server setup, backups; release and prod env scripts |
| `docs/screenshots/` | Images used by the README |

## Rules

- Public repo: CI and deploy run on GitHub-hosted runners only. Never add a self-hosted runner label to a workflow here.
- No secrets in the repo, ever. Local `.env` holds dev placeholders only; production values live in Bitwarden (`CVEWATCH__*`) and in `~/apps/cvewatch/.env` on the server, rendered by `scripts/prod-env.mjs`.
- Never surface numeric ids in URLs. Watches, channels and alerts use UUIDs; CVEs use their CVE/GHSA id.
- Watches, channels, API tokens and Telegram links belong to a team (`team_id`), never to a user; `user_id` on watches and channels only records who made them (null after that account is deleted). Every API route that touches team data starts with `requireTeam(event, action)` and loads rows through `ownedWatch`/`ownedChannel` with the team id (404 for anything outside the team). `tests/db/authz.test.ts` proves it; extend it for every new owned resource, and `tests/db/teams.test.ts` for anything about roles, members or invites. That includes every new `/api/v1` route (a read token on a write route, another user's token on the same id, a revoked and an expired token).
- API tokens (`cvw_` + 43 base64url characters, only the SHA-256 hash is stored, shown once at creation) are accepted as `Authorization: Bearer` only on `/api/v1/**` and `/mcp`. Every other route ignores the header, so a token never reaches the web app's routes (token minting, account deletion, admin). `/api/v1/**` accepts bearer tokens only, never the session cookie. Scopes are `read` and `write`, and `write` implies `read`; a handler declares what it needs. A token acts in the team it was made in, with at most its creator's current role there. A revoked, expired or unknown token is one identical 401, a suspended owner a 403. Never log or echo a token value; log the token id.
- Every `/api/v1/**` handler starts with `requireApi(event, scope, class)` from `server/utils/api-v1.ts`: it authenticates, checks the scope and spends fair use. The class is `reads`, `heavy` (preview) or `writes`; `meta` only uses the burst bucket (the usage endpoint). Add the route to `operations` in `shared/openapi.ts` in the same change: `tests/unit/openapi.test.ts` fails for a v1 route that is not documented. Handlers reuse `watch-api.ts` and `cve-feed.ts` and keep ownership through `ownedWatch`/`ownedChannel`; never copy a query into a v1 handler.
- Fair use is per team, never per token or member, and counts only bearer API v1 and MCP calls. Alert delivery and the web app are never counted. A team's plan is its owner's `users.plan`; limits come from `teamEntitlements(teamId)` (team limits) or `entitlements(userId)` (`ownedTeams`), defaults in `shared/entitlements.ts`, overridable with `NUXT_LIMITS_<PLAN>_<LIMIT>`; never write a limit number in a handler. Daily class counters are rows in `team_api_usage` with `metric` set to the class; `user_api_usage` keeps only the per-user request count (`metric = 'requests'`). A counter failure fails open and logs a warning. MCP tools call `consumeFairUse` and return `deniedFrom(result).message` as the tool error. Billing is not built: an admin sets `users.plan` by hand on the admin users page.
- MCP (`/mcp`) is Streamable HTTP, stateless and bearer-only. A POST without an `Authorization: Bearer` header is a 401 even when a session cookie rides along, a request with an `Origin` for another host is a 403, GET and DELETE are 405. Each POST builds its own `McpServer` and transport, bound to the caller, and drops them afterwards. Protocol messages (`initialize`, `tools/list`) cost no fair use; every tool call goes through `runTool` in `server/utils/mcp.ts`: scope check, then `consumeFairUse(auth, tool.cls)`, then the handler. A refused call comes back as an `isError` result (`deniedFrom(result).message` for limits, the REST status in the text for 404, 409 and 422); anything unexpected is logged without the arguments and answered with a generic message. Classes: `reads` for `search_cves`, `get_cve`, `list_kev`, `list_watches`, `get_watch`, `get_watch_alerts`, `list_channels`, `profile_schema` (the profile facts and the rules that read them); `heavy` for `preview_watch` (takes a `profile` patch and an `aiTriage` mode and returns each item's verdict and what would be delivered); `writes` (scope `write`) for `upsert_watch` and `delete_watch`; `meta` for `get_usage`. `upsert_watch` also sets `profile`, `aiTriage` and a channel route's `match`. CVE text in a result is untrusted (that includes the `insight` of `get_cve`): it sits in data fields next to a `notice`, never in a tool description. To add a tool: add its entry to `mcpTools` in `shared/mcp.ts` (name, description an agent can act on, scope, class, input schema with `.describe()` on every field), write its handler in `server/utils/mcp.ts` (the compiler asks for it), reuse the functions in `watch-api.ts` and `cve-feed.ts` instead of copying queries, and extend `tests/unit/mcp.test.ts` and `tests/db/mcp.test.ts` (read token on a write tool, another user's id, the fair-use class).
- A watch can carry a `key` (`watches.key`, lowercase `[a-z0-9][a-z0-9:._-]{0,63}`, unique per team through a partial index). MCP `upsert_watch` finds the watch by it, so a rerun updates; on update the fields it leaves out keep their value and `channels` replaces all links when given. In the REST API a watch body without `key` keeps the stored key (the web form never sends one) and `null` clears it; a key that another watch of the team has is a 409.
- Teams (`teams`, `team_members`, `team_invites`): every user gets a first team at sign-in (`ensureFirstTeam`), unless they arrive through an invite. Roles are `owner` (exactly one, enforced by a partial unique index), `admin`, `member` and `viewer`; `shared/teams.ts` says what each may do, and `requireTeam` checks it on the server for every request (`read`, `write`, `members`, `team`). A viewer gets `read` only, also for tokens and MCP. Nobody can assign `owner` or change their own role; ownership moves only through the transfer route, which keeps the old owner as admin. The request's team comes from the `x-cvewatch-team` header (set per tab by `app/plugins/team.ts`), then the `cvewatch-team` cookie, then the default team; a token is bound to the team it was made in and ignores both, and a token whose owner is no longer a member is the same 401 as an unknown one. Removing or leaving a member revokes their tokens in that team. Invites are links (`/invite#<secret>`, 43 base64url characters): only the SHA-256 hash is stored, the link is shown once, works once and expires after 7 days; the fragment never reaches the server, the page moves it into the short-lived `cvewatch-invite` cookie. No email is sent or stored. Account deletion removes teams where the user is alone and refuses (409) while they own a team with other members; an admin delete hands such a team to its oldest admin, else its oldest member.
- Migration `0012_teams` backfilled one team per existing user (team id = user id) and added the trigger `cvewatch_fill_team_id`, which fills `team_id` on inserts from an image older than teams, so a rollback to the previous release keeps working. Drop the trigger and its function in a later release (the contract step), and do not roll back across that release.
- Admin routes (`server/api/admin/**`) start with `requireAdmin`, which checks `NUXT_ADMIN_USERS` (`provider:providerId`, e.g. `github:123456`) on every request and answers 404 to everyone else. The session `admin` flag only shows the nav link. Extend the admin block in `tests/db/authz.test.ts` for every new admin route. Admin lists page on the server (`pageQuery`/`pageWindow`, 25 rows, `{ items, total, page, pageSize }`).
- A suspended user (`users.suspended_at`, set from the admin page) gets no session at sign-in, a 403 from `requireUserId`, is signed out by the session fetch hook (`server/plugins/session.ts`), and gets no alerts, digests or heartbeats (`notSuspended` in `server/utils/dispatch.ts`). A team whose owner is suspended is suspended with them: its members get a 403 "Team suspended" in it, and it gets no alerts, digests or heartbeats (`notSuspended` goes through `teams.owner_id`). Any new path that sends to a team or acts for it must respect both.
- Never pass a bare `Date` inside a raw `sql` template: postgres.js cannot send it. Use the typed operators (`lt`, `gte`, ...) so the column maps the value.
- Public read endpoints (no session, same answer for everyone) use `defineCachedEventHandler(..., publicCache(name, seconds))` from `server/utils/cache.ts`. The cache store is a bounded in-memory LRU (`nitro.storage.cache`), so keying on query strings is fine. Never cache a route that reads the session.
- CVE and advisory text is untrusted input to the model. It only ever reaches it inside the `<cve_data>` block built by `buildInsightMessage`, and what comes back is checked against the fixed form (`insightFieldsSchema`, strict, capped). Never add a free-text field to the form, never let model output pick a channel, a URL or a verdict directly, and never copy its summary into a message without the per-channel escaping.
- The AI features are off while `NUXT_ANTHROPIC_API_KEY` is empty, and everything must work then: no insight means the verdict is `unsure`, which delivers like `relevant`. Never send a watch, a profile, a channel or a user to the model, only the public text of one CVE. Tests use a stand-in client and never call the API.
- The verdict fails open. Only an explicit "no" in the profile rules a CVE out; a missing fact, a missing insight or an insight that contradicts the CVSS vector is `unsure`, and KEV and critical remote CVEs are always `relevant`. A new rule goes into `verdictRuleIds` with a `verdict.reason.<rule>` text in both locales and a case in `tests/unit/verdict.test.ts`; a new profile fact follows the steps at the top of `shared/profile.ts`.
- The agent skill sends only public package and product names, exact versions and profile facts, never file contents or secrets. When you add or rename an MCP tool, a profile fact, a rule type or ecosystem, a filter or a fair-use class, update `skills/cvewatch-stack/SKILL.md`, `inventory.md`, `exposure.md`, `rest.md` and `examples/cvewatch-sync.mjs` in the same change. The plugin has no `version` on purpose, so users follow commits.
- The relevance check never costs an alert and never waits long. `planNewAlert` decides at creation: mode `off` delivers at once; `label` delivers at once and the verdict is attached later; `downgrade` and `suppress` hold the alert `pending` only while the verdict still needs a model call (the CVE has no insight yet, the always-deliver rules do not apply and a key is set), otherwise they decide at once. `triage:alerts` (every minute) claims pending alerts atomically, makes the model calls outside any database transaction (run cap `NUXT_AI_TRIAGE_RUN_CAP`, 20 by default, plus the daily insight cap), and writes verdict and deliveries in one transaction. An alert pending for 10 minutes is delivered without a verdict (`timed_out`); a failure, a missing key, a deleted CVE or a watch switched to `off` all deliver. `not_relevant` goes to the digest (`downgrade`, `digest = true`, sent by `processDigests`, which first decides every pending alert) or is only recorded (`suppress`); `label`, `off` and `unsure` deliver. A suspended user's alerts resolve without deliveries.
- A digest counts as sent only when at least one channel it tried accepted it, so a failed send leaves its alerts for the next 15-minute run in the same digest hour; a partial failure still marks them sent.
- The verdict reaches people and receivers only for watches whose `ai_triage` is not `off`: the history, the `{{verdict}}`, `{{verdict.reason}}` and `{{insight.summary}}` template variables, a short verdict line in chat formatters and the `verdict` and `insight` keys of the webhook payload (always there, `null` when empty; documented in `docs/webhooks.md`). `POST /api/alerts/[id]/feedback` and `POST /api/v1/alerts/[id]/feedback` (`write` scope) store `correct`, `wrong` or `null` on an alert the caller owns; labels are deleted with the alert history and are part of the account export.
- Outbound requests to user-supplied URLs go through `server/utils/safe-http.ts` (https only, no private addresses, no redirects).
- Rate limits are per IP (nuxt-security, 300 requests per 5 minutes shared by all routes). A new route that is expensive and uncached, or that sends something out (webhooks, Telegram, email), gets its own tighter bucket in `routeRules` in `nuxt.config.ts` (token creation and the anonymous watch preview already have one). The per-IP buckets stay on top of fair use, so tests that make many calls give each simulated user their own `x-forwarded-for`.
- Passphrase accounts (`server/utils/passphrase.ts`, `/api/auth/passphrase/*`): the server generates a 12-word BIP39 phrase and stores only its SHA-256 hash as `users.provider_id` with provider `passphrase`. The account is created only after the user types the shown phrase back (`register` checks it against the hash held in the sealed session). There is no recovery, so never add a path that shows or resets a phrase.
- Mutating `/api` requests must carry an Origin (or Referer) matching the Host header (`server/middleware/origin.ts`). Never trust `X-Forwarded-Host` there; nginx overwrites it and `X-Forwarded-For`.
- All user-facing text comes from `i18n/locales/en.json` and `cs.json`; add keys to both.
- Schema changes: edit `server/database/schema.ts`, run `pnpm db:generate`, review the SQL, commit it. Migrations apply on boot. Destructive changes go expand then contract across two releases.
- `unimport` is pinned to 7.0.3 in `pnpm-workspace.yaml`: 7.1/7.2 break Nuxt 4.7.1 global components (`failed to find "LazyIcon"`). Remove the override once Nuxt ships a compatible pin and `pnpm build` passes without it.

## Conventions

- Server code logs through `server/utils/logger.ts` (structured JSON, level from `NUXT_LOG_LEVEL`), never `console.log`.
- Fetches to the fixed upstream sources use `server/utils/http.ts` (timeouts, retries); user URLs use `safe-http.ts` (see Rules).
- Validate request bodies and queries with schemas from `shared/validation.ts`, shared with the forms that send them.
- Comments say why, not what. Match the surrounding code; `pnpm lint:fix` applies the ESLint stylistic config.
- Commit messages: `type: short description` (`feat`, `fix`, `perf`, `refactor`, `docs`, `test`, `chore`). No emojis, no AI attribution trailers.
- Missing art gets a marked stand-in plus an entry in `art-source/asset-requests.json` in the same change.

## License and contributions

- Code is AGPL-3.0-only with additional terms in `NOTICE` (section 7). The footer credit in `app/layouts/default.vue` ("CVEWatch by Daniel Vazač", linking to the repository) and the "Source code" link are what the attribution term protects. Never remove or reword them, and keep `NOTICE` and `LICENSE` unchanged unless the maintainer asks.
- Outside contributions need a signed `CLA.md`. `.github/workflows/cla.yml` asks for it and stores signatures on the `cla-signatures` branch. That workflow runs on `pull_request_target` with a write token: it must never check out or run pull request code.
- Do not copy code under a license incompatible with AGPL-3.0 (for example proprietary snippets, or CC BY-NC). A new data source gets its license credited in the README data table, in `NOTICE` and, if the license asks for it, in the footer.

## Checks

| When | Run |
| --- | --- |
| During work | `pnpm lint:fix`, `pnpm typecheck`, the touched unit test file |
| Before a release | `pnpm check`, `pnpm build`, and `pnpm test:db` against `pnpm dev` |
| After changing the skill, the manifests or the sync example | `claude plugin validate .` and `node examples/cvewatch-sync.mjs --dry-run` with `CVEWATCH_CONFIG` pointing at a test config |

Do not run `nuxt typecheck` while `pnpm dev` is running: it regenerates `.nuxt` under the dev server.

## Jobs

Nitro scheduled tasks (`nuxt.config.ts`) run inside the app container: CVE List delta every 5 min, GHSA and release feeds every 10 min, KEV and vulnerability names (Named Vulnerabilities Dataset, CC BY-SA 4.0, credited in the footer) hourly, EPSS daily, digests and the stale-source check every 15 min, weekly heartbeat, nightly prune. `NUXT_JOBS_ENABLED=false` turns them off. `triage:insight` (every 5 minutes, off without a key) gives the CVEs that matched an alert in the last 7 days or were added to KEV in the last 30 their insight, at most `NUXT_AI_INSIGHT_RUN_CAP` (50) per run and `NUXT_AI_INSIGHT_DAILY_CAP` (1000) per UTC day, and stops after three failures in a row. `triage:alerts` (every minute, see Rules) decides the alerts held for the relevance check. Source state is in the `sources` table and on `/status`. Every task run goes through `runJob`, which writes `job_runs` (the admin task log, 30 days). API traffic is counted per normalized route and hour in `api_usage` and per user and day in `user_api_usage` with `metric = 'requests'` (90 days; the fair-use class counters are in `team_api_usage`, also 90 days), flushed once a minute by `server/plugins/usage.ts`.

## Release and deploy

`pnpm deploy:patch|minor|major` runs `scripts/release.mjs`: gate, bump, tag, two pushes, then follows `.github/workflows/deploy.yml` (gate, amd64 and arm64 image builds, multi-arch tag, SSH deploy, `/health` version check). Check it with `node scripts/release.mjs patch --dry-run`, never through `pnpm run`.

The server is the Oracle VM (`130.61.191.51`, arm64, Oracle Linux with SELinux). The app runs as `vazy` from `~/apps/cvewatch`, like the other apps there, behind the host nginx.

Secrets in the GitHub environment `production`, which only `v*` tags may deploy to:

| Secret | Value |
| --- | --- |
| `DEPLOY_HOST` | `130.61.191.51` |
| `DEPLOY_USER` | `vazy` |
| `DEPLOY_SSH_KEY` | private key used only for this deploy, also in Bitwarden as `CVEWATCH__ORACLE_DEPLOY_SSH_KEY` |
| `DEPLOY_KNOWN_HOSTS` | `ssh-keyscan` output for the host |

One-time server setup, from a machine with the VM login key (`~/.ssh/id_hive`) and `bws`:

1. `node scripts/prod-env.mjs init` creates the generated secrets in Bitwarden. Add the rest as `CVEWATCH__<KEY>` (`NUXT_ADMIN_USERS` at least) until `node scripts/prod-env.mjs check` passes. The GitHub OAuth pair is optional; without it users sign in with a passphrase. Your own admin entry (`passphrase:<hash>` or `github:<id>`) is shown on the Account page.
2. Copy `deploy/server-setup.sh` and `deploy/ci-deploy.sh` to the VM and run the setup with the sudo password (`INFRA__ORACLE_HOST_PASSWORD`) as the only stdin line and the deploy public key as the argument. It creates the folder, binds the key to `ci-deploy.sh` as a forced command, sets up the nginx vhost and certificate for `cve.vazac.dev`, enables the SELinux proxy permission and installs the backup cron. Safe to re-run; re-run it after changing `ci-deploy.sh`.
3. `node scripts/prod-env.mjs render | ssh -i ~/.ssh/id_hive vazy@130.61.191.51 'umask 077; cd apps/cvewatch && cat > .env.new && grep -q ^NUXT_APP_SECRET=. .env.new && mv .env.new .env || { rm -f .env.new; echo render failed, .env untouched >&2; exit 1; }'`. It writes a temp file and swaps it in only when the render produced a complete file, so a failed render never empties the live `.env`. Re-run it after changing a secret, then restart with `docker compose up -d` on the server.

The deploy key can only run `deploy/ci-deploy.sh`: `deploy <tag> <user>` (fetches `compose.yaml` and `backup.sh` for that tag from this public repo, pulls, restarts) and `status`. CI never uploads files or runs its own commands on the server.

Rollback: on the server, `cd ~/apps/cvewatch && IMAGE_TAG=v<previous> docker compose up -d`. Images for every tag stay in GHCR. Do not roll back across a destructive migration.

## Error reporting

Sentry (`@sentry/nuxt`), project `cvewatch` in org `daniel-vazac` on the EU region (de.sentry.io). Errors only: no tracing or replay, `sendDefaultPii` off, and the project drops IP addresses. The DSN is `NUXT_PUBLIC_SENTRY_DSN` (Bitwarden `CVEWATCH__NUXT_PUBLIC_SENTRY_DSN`), required by `prod-env.mjs check`; empty means off, which is the default in dev. The server config is preloaded with `node --import` in the Dockerfile, so it reads `process.env`, not runtime config. Scheduled jobs report once when they start failing, not on every retry. After the first deploy, confirm it end to end: signed in as admin, run `await $fetch('/api/admin/sentry-test', { method: 'POST' })` in the browser console and check the event arrives.

## Backups

**Production has no backups.** Decided on 2026-12-16: no off-host copies and no production restore drill for now.

What exists: `deploy/backup.sh` writes a nightly `pg_dump -Fc` to `~/apps/cvewatch/backups` on the same VM and keeps 14 days (cron installed by `server-setup.sh`). A local restore drill of the dump format passed on 2026-12-16 (every table count matched).

Accepted risk:
- Bad migration or accidental delete: restore from the last local dump, up to 24 hours of user changes lost, about 30 minutes to restore.
- Loss of the VM or its disk: every account, watch, channel and alert history is gone; users set them up again. CVE, KEV, EPSS and release data re-ingests from upstream on the next runs (`NUXT_BACKFILL_DAYS` for the CVE List).

To end this: copy the dumps off the host, restore one production dump into a scratch database, and replace this section with the date and the new RPO/RTO.
