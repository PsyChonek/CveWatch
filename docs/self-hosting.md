# Run your own CVEWatch

Every release is published as a multi-arch image (`linux/amd64`, `linux/arm64`) at `ghcr.io/psychonek/cvewatch`.

1. Copy [`deploy/compose.yaml`](../deploy/compose.yaml) to a folder, and [`deploy/.env.example`](../deploy/.env.example) next to it as `.env`.
2. Set `NUXT_PUBLIC_SITE_URL` to your address and generate the three secrets:
   ```bash
   sed -i -e "s|^POSTGRES_PASSWORD=$|POSTGRES_PASSWORD=$(openssl rand -hex 24)|" \
     -e "s|^NUXT_APP_SECRET=$|NUXT_APP_SECRET=$(openssl rand -base64 32)|" \
     -e "s|^NUXT_ENCRYPTION_KEY=$|NUXT_ENCRYPTION_KEY=$(openssl rand -base64 32)|" .env
   ```
   That is all it needs: users sign in with a 12-word passphrase. GitHub sign-in is optional (`NUXT_OAUTH_GITHUB_*` and `NUXT_APP_URL`). The file explains each value.
3. `docker compose up -d` and put a TLS reverse proxy in front of `127.0.0.1:3092`.
4. To get the admin page, sign in, copy the account id from the Account page into `NUXT_ADMIN_USERS` and run `docker compose up -d` again.

The first boot runs the migrations and backfills `NUXT_BACKFILL_DAYS` days of CVE records. `/health` reports the running version. Keep the footer credit: the [license](../README.md#license) requires it on public instances.

## Admin page

The admin page at `/app/admin` (system facts, usage per user, API calls, task runs and errors, database sizes, run a task now) is open to the accounts listed in `NUXT_ADMIN_USERS` as `provider:providerId`.

## Limits

The limits per plan are defaults in `shared/entitlements.ts`. Override any of them without code through `NUXT_LIMITS_<PLAN>_<LIMIT>`, for example `NUXT_LIMITS_FREE_READS_PER_DAY=5000` or `NUXT_LIMITS_SUPPORTER_ACTIVE_TOKENS=50` (limits: `BURST_PER_MINUTE`, `READS_PER_DAY`, `HEAVY_PER_DAY`, `WRITES_PER_DAY`, `ACTIVE_TOKENS`). There is no billing: an admin moves a user to the supporter plan from the admin users page.

## Relevance check

Optional, off until you set an Anthropic API key. See [relevance-check.md](relevance-check.md) for the variables, the caps and what is sent.
