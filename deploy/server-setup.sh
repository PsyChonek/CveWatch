#!/usr/bin/env bash
# One-time (and safe to re-run) setup of the Oracle VM for CveWatch.
# Runs on the VM as the deploy user (vazy, in the docker group, sudo with a password).
#
#   scp deploy/server-setup.sh deploy/ci-deploy.sh vazy@<vm>:
#   <sudo password> | ssh vazy@<vm> 'bash server-setup.sh "<deploy public key>"; rm -f server-setup.sh ci-deploy.sh'
#
# The sudo password is the first line on stdin and nothing else is read from it.
# What it does: app folder, the CI deploy key bound to the ci-deploy.sh forced
# command, nginx vhost with a certbot certificate, SELinux proxy permission,
# nightly backup cron.
# It never writes .env; render that with scripts/prod-env.mjs.
set -euo pipefail

IFS= read -r PW || true
DEPLOY_PUBKEY="${1:?usage: server-setup.sh '<deploy public key>'}"

FQDN=cve.vazac.dev
APP_DIR="$HOME/apps/cvewatch"
FORCED_COMMAND="$HOME/.local/bin/cvewatch-ci-deploy"
VHOST=/etc/nginx/sites-available/$FQDN

S() { printf '%s\n' "$PW" | sudo -S -p '' "$@"; }

install_vhost() {
  local tmp
  tmp=$(mktemp)
  cat > "$tmp"
  S install -m 644 "$tmp" "$VHOST"
  rm -f "$tmp"
  S ln -sfn "$VHOST" "/etc/nginx/sites-enabled/$FQDN"
  if command -v restorecon > /dev/null; then S restorecon "$VHOST"; fi
  if S nginx -t; then S systemctl reload nginx; else echo "nginx -t failed, not reloading" >&2; exit 1; fi
}

http_block() {
  cat <<EOF
server {
    listen 80;
    server_name $FQDN;

    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 301 https://\$host\$request_uri; }
}
EOF
}

main() {
  for tool in docker crontab curl; do
    command -v "$tool" > /dev/null || { echo "missing on this host: $tool" >&2; exit 1; }
  done
  docker compose version > /dev/null || { echo "docker compose plugin missing" >&2; exit 1; }
  S true || { echo "sudo password rejected" >&2; exit 1; }
  local here
  here=$(dirname "$0")
  [ -f "$here/ci-deploy.sh" ] || { echo "ci-deploy.sh must sit next to this script" >&2; exit 1; }

  echo "== app folder $APP_DIR"
  mkdir -p "$APP_DIR/backups"
  chmod 700 "$APP_DIR"

  local port=3092
  if [ -f "$APP_DIR/.env" ]; then
    port=$(sed -n 's/^CVEWATCH_PORT=//p' "$APP_DIR/.env" | tail -1)
    port=${port:-3092}
  fi
  if curl -s -o /dev/null --max-time 3 "http://127.0.0.1:$port/" \
    && ! grep -q '^cvewatch-app' <<< "$(docker ps --format '{{.Names}}')"; then
    echo "port $port already answers and it is not CveWatch; set CVEWATCH_PORT in .env" >&2
    exit 1
  fi

  echo "== deploy key"
  # Outside the app folder, so nothing the deploy writes can replace it.
  install -D -m 755 "$here/ci-deploy.sh" "$FORCED_COMMAND"
  install -d -m 700 "$HOME/.ssh"
  touch "$HOME/.ssh/authorized_keys"
  chmod 600 "$HOME/.ssh/authorized_keys"
  local key_body key_line
  key_body=$(printf '%s' "$DEPLOY_PUBKEY" | awk '{print $2}')
  # restrict: no pty, no forwarding. command=: the key runs ci-deploy.sh whatever the client asks for.
  key_line="restrict,command=\"$FORCED_COMMAND\" $DEPLOY_PUBKEY"
  if grep -qxF "$key_line" "$HOME/.ssh/authorized_keys"; then
    echo "already authorized"
  elif grep -qF "$key_body" "$HOME/.ssh/authorized_keys"; then
    # Rewriting authorized_keys by script risks locking out the admin login; leave it to a human.
    echo "this key is in authorized_keys with other options; replace that line with:" >&2
    echo "$key_line" >&2
    exit 1
  else
    printf '%s\n' "$key_line" >> "$HOME/.ssh/authorized_keys"
    echo "added, bound to $FORCED_COMMAND"
  fi

  echo "== SELinux"
  if command -v getenforce > /dev/null && [ "$(getenforce)" = Enforcing ]; then
    if grep -q 'off$' <<< "$(getsebool httpd_can_network_connect)"; then
      S setsebool -P httpd_can_network_connect 1
      echo "nginx may now proxy to local ports"
    else
      echo "httpd_can_network_connect already on"
    fi
  else
    echo "not enforcing, nothing to do"
  fi

  echo "== nginx and certificate for $FQDN"
  S mkdir -p /var/www/certbot
  if ! S test -f "/etc/letsencrypt/live/$FQDN/fullchain.pem"; then
    http_block | install_vhost
    S certbot certonly --webroot -w /var/www/certbot -d "$FQDN" \
      --non-interactive --agree-tos --keep-until-expiring \
      --deploy-hook 'nginx -t && systemctl reload nginx'
  fi
  {
    http_block
    cat <<EOF

server {
    listen 443 ssl;
    http2 on;
    server_name $FQDN;
    server_tokens off;

    ssl_certificate /etc/letsencrypt/live/$FQDN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$FQDN/privkey.pem;

    # The app (nuxt-security) sets CSP, HSTS and the other security headers itself.
    location / {
        proxy_pass http://127.0.0.1:$port;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        # Overwrite, never append: the rate limiter trusts the leftmost value, and nginx is the only proxy.
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        # Same for the host: never pass on a client-supplied value.
        proxy_set_header X-Forwarded-Host \$host;
        proxy_read_timeout 60s;
    }
}
EOF
  } | install_vhost

  echo "== backup cron"
  local line="15 2 * * * sh $APP_DIR/backup.sh >> $APP_DIR/backups/backup.log 2>&1"
  { crontab -l 2>/dev/null | grep -vF "$APP_DIR/backup.sh" || true; echo "$line"; } | crontab -
  echo "$line"

  echo
  if [ -f "$APP_DIR/.env" ]; then
    echo "done. .env is in place, the next v* tag deploys."
  else
    echo "done. Still missing: $APP_DIR/.env (render it with scripts/prod-env.mjs)."
  fi
}

main < /dev/null
