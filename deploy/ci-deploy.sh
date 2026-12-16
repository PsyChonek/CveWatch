#!/usr/bin/env bash
# Forced command for the CI deploy key (installed by server-setup.sh, outside the
# app folder). The key can run exactly these and nothing else:
#
#   deploy <vX.Y.Z> <ghcr user>   registry token on stdin
#   status
#
# Compose files are fetched from the public repo at the tag, never uploaded by CI,
# so a leaked key can only redeploy a release that already exists.
set -euo pipefail

REPO=PsyChonek/CveWatch
APP_DIR="$HOME/apps/cvewatch"

fail() {
  echo "$1" >&2
  exit 1
}

read -r verb tag user extra <<< "${SSH_ORIGINAL_COMMAND:-}"
[ -z "${extra:-}" ] || fail "too many arguments"
cd "$APP_DIR"

case "$verb" in
  deploy)
    [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "not a release tag: $tag"
    [[ "$user" =~ ^[A-Za-z0-9-]{1,39}$ ]] || fail "not a GitHub user name: $user"
    [ -f .env ] || fail "::error::~/apps/cvewatch/.env is missing on the server. Render it with scripts/prod-env.mjs (see AGENTS.md)."
    IFS= read -r token || fail "registry token expected on stdin"

    umask 077
    for file in compose.yaml backup.sh; do
      curl -fsSL --max-time 30 -o "$file.new" "https://raw.githubusercontent.com/$REPO/$tag/deploy/$file"
      mv "$file.new" "$file"
    done

    # The token is the workflow's GITHUB_TOKEN (dies with the job); the login is dropped right after the pull.
    trap 'docker logout ghcr.io > /dev/null 2>&1 || true' EXIT
    printf '%s\n' "$token" | docker login ghcr.io -u "$user" --password-stdin > /dev/null
    IMAGE_TAG=$tag docker compose pull app
    docker logout ghcr.io > /dev/null
    IMAGE_TAG=$tag docker compose up -d
    docker image prune -f > /dev/null
    ;;
  status)
    docker compose ps
    docker compose logs --tail 100 app
    ;;
  *)
    fail "allowed: deploy <vX.Y.Z> <ghcr user> | status"
    ;;
esac
