# Contributing to CVEWatch

Bug reports, missed-alert reports, translations and pull requests are all
welcome. This page covers what you need before your first pull request.

## Before you start

- **Small fixes** (typos, copy, an obvious bug): open the pull request directly.
- **Anything bigger** (a new channel, data source, filter, page or schema change):
  open a [feature request](https://github.com/PsyChonek/CveWatch/issues/new/choose)
  first, so we agree on the approach before you spend an evening on it.
- **Security problems** never go into an issue or pull request. See
  [SECURITY.md](SECURITY.md).

## Set up

You need Node 24, pnpm 11 and Docker.

```bash
pnpm install
pnpm db:up               # Postgres 17 on 127.0.0.1:5433
cp .env.example .env     # then fill NUXT_APP_SECRET and NUXT_ENCRYPTION_KEY (openssl rand -base64 32)
pnpm dev
```

Sign in with `http://localhost:3000/auth/dev?name=alice`. Dev login only exists
in development builds. `/auth/dev?name=admin` opens the admin page, because the
example `.env` lists `dev:admin` in `NUXT_ADMIN_USERS`. The first boot backfills
`NUXT_BACKFILL_DAYS` days of CVE records.

## Project rules

[AGENTS.md](AGENTS.md) holds the rules for this codebase, for people and coding
agents alike. Read the Rules section before you touch the API. The ones
reviewers check most:

- Every API route that reads or changes team data starts with `requireTeam` and
  loads rows through `ownedWatch`/`ownedChannel`, and answers 404 for anything
  outside the team. Extend `tests/db/authz.test.ts` for every new owned resource.
- All user-facing text lives in `i18n/locales/en.json` and `cs.json`. Add new
  keys to both. If you do not speak Czech, put the English text in `cs.json`
  and say so in the pull request.
- Requests to user-supplied URLs go through `server/utils/safe-http.ts`.
- Input is validated with zod schemas from `shared/validation.ts`.
- Server code logs through `server/utils/logger.ts`, never `console.log`.
- No numeric ids in URLs. Watches, channels and alerts use UUIDs.

## Checks

| Command | What it runs |
| --- | --- |
| `pnpm lint:fix` | format and lint |
| `pnpm check` | lint, typecheck, unit tests (CI runs the same) |
| `pnpm test:db` | two-account authorization test against a running dev server (`CVEWATCH_TEST_URL`; add `CVEWATCH_TEST_ADMIN=admin` to cover the admin login) |
| `pnpm build` | production build to `.output/` |
| `pnpm db:generate` | new SQL migration from `server/database/schema.ts` |
| `pnpm deploy:patch` | release: gate, tag, push, follow the deploy |

Do not run `pnpm typecheck` while `pnpm dev` is running; both write to `.nuxt`.

## Commits and pull requests

- Commit messages: `type: short description`, where type is `feat`, `fix`,
  `perf`, `refactor`, `docs`, `test` or `chore`. Example:
  `fix: match GHSA aliases case-insensitively`.
- Keep a pull request to one change. Fill in the template, including how you
  tested it. UI changes need screenshots at desktop and mobile width.
- Schema changes: edit `server/database/schema.ts`, run `pnpm db:generate`,
  read the generated SQL and commit it. A destructive change (drop, rename,
  narrowing a type) is split over two releases.

## Contributor License Agreement

The first time you open a pull request, a bot asks you to sign the
[Contributor License Agreement](CLA.md) by posting one sentence as a comment.
You sign once for all future contributions.

The CLA lets the maintainer keep relicensing the project, for example to offer
a commercial license next to the AGPL, without tracking down every contributor.
You keep the copyright in your work, and your authorship stays in the git
history.

## License

CVEWatch is licensed under the [GNU AGPL v3](LICENSE) with an attribution term
in [NOTICE](NOTICE): any copy or modified version that runs as a website has to
show "Based on CVEWatch by Daniel Vazač" with a link back to this repository.

## Code of conduct

Be kind and specific. This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md).
