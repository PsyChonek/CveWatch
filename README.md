<div align="center">

<img src="public/favicon.svg" width="72" height="72" alt="CVEWatch logo">

# CVEWatch

**CVE alerts for the software you run.**

New CVEs, CISA KEV entries and GitHub advisories, matched to your stack and posted to Slack, Discord, Microsoft Teams, Telegram or any HTTPS webhook.

[![CI](https://github.com/PsyChonek/CveWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/PsyChonek/CveWatch/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Live at cve.vazac.dev](https://img.shields.io/badge/live-cve.vazac.dev-181c23)](https://cve.vazac.dev)
[![Nuxt 4](https://img.shields.io/badge/Nuxt-4-00DC82?logo=nuxt&logoColor=white)](https://nuxt.com)
[![PostgreSQL 17](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org)

[Open the app](https://cve.vazac.dev) | [Browse CVEs](https://cve.vazac.dev/cve) | [Guide](https://cve.vazac.dev/guide) | [Run your own](#run-your-own) | [Contribute](CONTRIBUTING.md)

<br>

<img src="docs/screenshots/home.png" width="900" alt="CVEWatch home page with a stack preview, source freshness, recently exploited and latest critical CVEs">

</div>

## What it does

You describe your stack as rules, add filters, and pick where alerts go. CVEWatch checks new and updated CVE records every five minutes and sends a message when one matches. When CISA adds a CVE you match to the Known Exploited Vulnerabilities catalog, you get a second alert, even if the CVE is old.

- **Rules that match how CVE records name things.** Keywords, vendor and product, package and ecosystem (npm, NuGet, Maven, pip, Go, RubyGems, Composer, Rust and more) and GitHub repositories. Add "IIS" and the editor suggests ".NET Framework", because that is where the December 2026 IIS bug (CVE-2026-142748) was filed.
- **Filters against noise.** Minimum CVSS, minimum EPSS (a CVE whose EPSS later rises past it alerts then, however old), known-exploited only, exclusion terms, a switch for CVEs nobody has scored yet, and attack-path filters read from the CVSS vector (network only, no account needed, no user action needed). A CVE without a vector always passes.
- **Version-aware rules.** List the versions you run on a product or package rule and CVEWatch skips a CVE only when its version data clearly rules out every one of them. Missing or unclear data still alerts, and so does a listed version that is only a release line (`24`) or a tag (`latest`, `24.x`).
- **No waiting for NVD.** Matching runs on the CVE record as soon as it is published, before NVD has enriched it.
- **Fixes before the CVE.** For watched GitHub repositories CVEWatch also posts new releases, since a fix often ships before its CVE is published.
- **Instant or daily.** Each watch alerts right away or once a day at the hour you choose. A burst of matches becomes one message per channel.
- **Routes and message text per channel.** Send only high severity or newly exploited CVEs to the urgent channel and everything else to a quieter one, using the same conditions as the filters. Conditions can be grouped for "and", "or" and "not", on a route or on the watch itself, for example "on the KEV list or EPSS at least 10%, and not local only". Each channel can also use its own message text, filled in from a fixed list of variables such as the CVE id, score and affected products.
- **Signed webhooks.** Generic webhooks carry an HMAC-SHA256 signature over a timestamp and the body, so receivers can reject forged and replayed requests ([format and verification](docs/webhooks.md)). Message text can be customized per channel and per watch with placeholders and KEV or severity sections ([how messages are built](docs/messages.md)). Channel URLs and chat ids are encrypted at rest.
- **Teams.** Watches, channels and tokens belong to a team. Invite people with a one-time link (no emails involved) as admin, member or viewer, hand the team over, or keep a separate team per client or system.
- **API tokens.** Create a token for your team (`cvw_...`, read or read and write, with an optional expiry) on the API tokens page and call the stable `/api/v1` with it: CVE search, the KEV list, your watches, channels and alerts, and your usage. The [OpenAPI 3.1 description](https://cve.vazac.dev/api/v1/openapi.json) is public. Calls are fair-use limited per team, not per token or member (a per-minute burst plus daily counts for reads, previews and writes), and alerts sent to your channels never count against them.
- **Connect an AI agent.** CVEWatch runs an MCP server at `/mcp` (Streamable HTTP, same tokens and fair-use limits as the API). For Claude Code: `claude mcp add --transport http cvewatch https://cve.vazac.dev/mcp --header "Authorization: Bearer cvw_..."`. The agent can search CVEs, read the KEV list, preview what a watch would have caught (with the relevance verdict of each CVE), read which profile facts the check uses, and read your watches and alerts. With a read and write token it can also create and change watches. It names each watch with a key you choose (for example `stack:api-prod`), so running it again updates the watch instead of adding a copy. Your channels and their webhook URLs stay in the web app and are never shown to the agent.
- **Agent skill.** Install it in Claude Code with `/plugin marketplace add PsyChonek/CveWatch` and `/plugin install cvewatch@cvewatch`, then ask your agent to analyze your infra. It reads lockfiles, Dockerfiles and compose files on your machine, sends only package names, versions and exposure facts, previews the last 30 days, and saves watches only after you approve. See [docs/skill.md](docs/skill.md). A GitHub Action example in [examples/](examples) keeps a watch in step with your lockfiles.
- **Product catalog.** [/products](https://cve.vazac.dev/products) lists every vendor and product the CVE records name, with their CVE, critical and KEV counts. Each product has its own page with its CVEs and a button that starts a watch for it.
- **Team inventory.** List the products and packages your team runs, see which ones no watch covers yet, and turn them into watch rules in one step. The watch form suggests them as you edit rules and conditions.
- **Source freshness in the open.** Every CVE has its own page, and [/status](https://cve.vazac.dev/status) shows when each source last updated. Each channel can get a weekly check-in, so silence means "nothing matched", not "something broke".

<div align="center">
<img src="docs/screenshots/cve.png" width="900" alt="CVE detail page with CVSS, EPSS, KEV status and affected products">
</div>

## How it works

```mermaid
flowchart LR
  subgraph sources [Sources]
    cvelist[CVE List V5<br>every 5 min]
    ghsa[GitHub Advisory DB<br>every 10 min]
    kev[CISA KEV<br>hourly]
    epss[FIRST EPSS<br>daily]
    rel[GitHub releases<br>every 10 min]
  end
  sources --> ingest[Ingest tasks] --> db[(Postgres)]
  db --> match[Matcher<br>your watches] --> dispatch[Dispatch<br>group, retry, digest]
  dispatch --> slack[Slack]
  dispatch --> discord[Discord]
  dispatch --> teams[Teams]
  dispatch --> telegram[Telegram]
  dispatch --> webhook[Webhook]
```

Everything runs in one Nuxt app: Nitro scheduled tasks ingest the feeds, store normalized records in Postgres, match the ones that changed against every active watch and deliver the results. There is no queue or worker fleet to run.

## Data sources

| Source | What it adds | Refresh |
| --- | --- | --- |
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | Every published CVE record, CNA and ADP data | 5 min |
| [GitHub Advisory Database](https://github.com/advisories) (CC BY 4.0) | Package names and ecosystems | 10 min |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation, due dates, ransomware use | hourly |
| [FIRST EPSS](https://www.first.org/epss/) | Exploit probability | daily |
| GitHub release feeds | New releases of watched repositories | 10 min |
| [Named Vulnerabilities Dataset](https://github.com/mayur-esh/named-vulnerabilities), PenTestIT.com (CC BY-SA 4.0) | Names like Log4Shell or NemesIIS for search and titles; aliases listed together are split into separate names | hourly |
| [Anthropic Claude](https://www.anthropic.com/) (optional, needs your API key) | A fixed-form reading of the public CVE text: how an attacker reaches the flaw and what it needs. Made once per CVE, shared by all users | when a CVE first matters, capped |

## Relevance check

A watch can carry an exposure profile: whether the service faces the internet, whether admins sign in only through SSO, which optional modules are switched on, who can get a shell and who the users are. Every fact is yes, no or not set, and not set never counts as no.

For a CVE that matters (it matched an alert in the last week, or CISA added it to KEV in the last month), CVEWatch can read the public description once with a language model and fill in a fixed form: the attack path (network, adjacent, local, physical), and whether it needs an account, admin rights, user interaction, a non-default setting or an optional feature. The form is stored with the CVE and shared by every user. The model sees the text of that one CVE and nothing else, never a watch, a profile, a channel or a user. Its answer has to match the form exactly, so a description that tries to give the model orders can change nothing but the fields.

The verdict (relevant, unsure or not relevant) is then worked out per watch by fixed rules, without a model, and comes with the rule and the profile facts behind it. A CVE is ruled out only by a stated no in the profile, for example a flaw that needs a local shell on a host where you said untrusted people have none, or one that needs the SAML module when your module list has no SAML. Known exploited CVEs and critical ones reachable over the network without privileges are always relevant. A missing insight, a missing fact or an insight that contradicts the CVSS vector gives unsure, and unsure is delivered like relevant. A watch stores what a not relevant verdict should do (`aiTriage`: off, label, downgrade or suppress, label by default): label sends the alert at once with the verdict attached, downgrade moves it to the daily digest and suppress only records it in the watch history. Downgrade and suppress hold an alert until the CVE has its insight, at most 10 minutes, then send it without a verdict. You can mark any verdict right or wrong in the alert history. A channel route can match all of its conditions or any one of them, and a route can use the verdict as a condition.

It is off until you set `NUXT_ANTHROPIC_API_KEY`, and everything else works without it. `NUXT_AI_MODEL` picks the model (default `claude-haiku-5-5`, the cheapest). Two caps bound the bill: `NUXT_AI_INSIGHT_RUN_CAP` insights per run of the five-minute task (default 50) and `NUXT_AI_INSIGHT_DAILY_CAP` per UTC day (default 1000). `NUXT_AI_TRIAGE_RUN_CAP` bounds the model calls of one minute-long run of the task that decides held alerts (default 20). Using a key makes Anthropic a processor of the CVE text you send, so name it in your privacy policy first.

## Run your own

Every release is published as a multi-arch image (`linux/amd64`, `linux/arm64`) at `ghcr.io/psychonek/cvewatch`.

1. Copy [`deploy/compose.yaml`](deploy/compose.yaml) to a folder, and [`deploy/.env.example`](deploy/.env.example) next to it as `.env`.
2. Set `NUXT_PUBLIC_SITE_URL` to your address and generate the three secrets:
   ```bash
   sed -i -e "s|^POSTGRES_PASSWORD=$|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" \
     -e "s|^NUXT_APP_SECRET=$|NUXT_APP_SECRET=$(openssl rand -base64 32)|" \
     -e "s|^NUXT_ENCRYPTION_KEY=$|NUXT_ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
   ```
   That is all it needs: users sign in with a 12-word passphrase. GitHub sign-in is optional (`NUXT_OAUTH_GITHUB_*` and `NUXT_APP_URL`). The file explains each value.
3. `docker compose up -d` and put a TLS reverse proxy in front of `127.0.0.1:3092`.
4. To get the admin page, sign in, copy the account id from the Account page into `NUXT_ADMIN_USERS` and run `docker compose up -d` again.

The first boot runs the migrations and backfills `NUXT_BACKFILL_DAYS` days of CVE records. `/health` reports the running version. Keep the footer credit: the [license](#license) requires it on public instances.

## Development

Requirements: Node 24, pnpm 11, Docker.

```bash
pnpm install
pnpm db:up               # Postgres 17 on 127.0.0.1:5433
cp .env.example .env     # then fill NUXT_APP_SECRET and NUXT_ENCRYPTION_KEY (openssl rand -base64 32)
pnpm dev
```

Sign in locally with `http://localhost:3000/auth/dev?name=alice` (dev builds only). The first boot backfills `NUXT_BACKFILL_DAYS` days of CVE records.

The limits per plan are defaults in `shared/entitlements.ts`. Override any of them without code through `NUXT_LIMITS_<PLAN>_<LIMIT>`, for example `NUXT_LIMITS_FREE_READS_PER_DAY=5000` or `NUXT_LIMITS_SUPPORTER_ACTIVE_TOKENS=50` (limits: `BURST_PER_MINUTE`, `READS_PER_DAY`, `HEAVY_PER_DAY`, `WRITES_PER_DAY`, `ACTIVE_TOKENS`). There is no billing: an admin moves a user to the supporter plan from the admin users page.

The admin page at `/app/admin` (system facts, usage per user, API calls, task runs and errors, database sizes, run a task now) is open to the accounts listed in `NUXT_ADMIN_USERS` as `provider:providerId`. The example `.env` lists `dev:admin`, so `/auth/dev?name=admin` gets in.

| Command | What it runs |
| --- | --- |
| `pnpm check` | lint, typecheck, unit tests (the release gate) |
| `pnpm test:db` | two-account authorization test against a running dev server (`CVEWATCH_TEST_URL`; add `CVEWATCH_TEST_ADMIN=admin` to cover the admin login) |
| `pnpm build` | production build to `.output/` |
| `pnpm db:generate` | new SQL migration from `server/database/schema.ts` |
| `pnpm deploy:patch` | release: gate, tag, push, follow the deploy |

Rules for the codebase, for people and coding agents alike, are in [AGENTS.md](AGENTS.md).

### Deployment

A `v*` tag builds the multi-arch image, publishes `deploy/` to the server over SSH and restarts the Compose stack, then waits until `/health` reports the new version. See [AGENTS.md](AGENTS.md) for server setup, secrets and rollback.

## Contributing

Bug reports, [wrong or missed alerts](https://github.com/PsyChonek/CveWatch/issues/new/choose), translations and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first; your first pull request asks you to sign the [CLA](CLA.md).

Found a vulnerability? Report it privately, as described in [SECURITY.md](SECURITY.md).

## License

CVEWatch is free software under the [GNU Affero General Public License v3.0](LICENSE), with additional terms in [NOTICE](NOTICE). In short:

- You can use, study, change and self-host it, also commercially.
- If you run a modified version for others over a network, you must offer them its source code under the same license.
- Every public instance shows the credit "Based on CVEWatch by Daniel Vazač", linking to this repository, and does not present itself as the original service.

Advisory data keeps its upstream license: GitHub Advisory Database content is CC BY 4.0, the Named Vulnerabilities Dataset is CC BY-SA 4.0.

<div align="center">
<br>
Built and run by <a href="https://github.com/PsyChonek">Daniel Vazač</a>
</div>
