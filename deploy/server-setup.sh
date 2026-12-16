#!/usr/bin/env bash
# One-time (and safe to re-run) setup of the Oracle VM for CveWatch.
# Runs on the VM as the deploy user (vazy, in the docker group, sudo with a password).
#
#   scp deploy/server-setup.sh vazy@<vm>:cvewatch-setup.sh
#   <sudo password> | ssh vazy@<vm> 'bash cvewatch-setup.sh "<deploy public key>"; rm -f cvewatch-setup.sh'
#
# The sudo password is the first line on stdin and nothing else is read from it.
# What it does: app folder, deploy key in authorized_keys, nginx vhost with a
# certbot certificate, SELinux proxy permission, nightly backup cron.
# It never writes .env; render that with scripts/prod-env.mjs.
set -euo pipefail

IFS= read -r PW || true
DEPLOY_PUBKEY="${1:?usage: server-setup.sh '<deploy public key>'}"

FQDN=cve.vazac.dev
APP_DIR="$HOME/apps/cvewatch"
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
  for tool in docker rsync crontab curl; do
    command -v "$tool" > /dev/null || { echo "missing on this host: $tool" >&2; exit 1; }
  done
  docker compose version > /dev/null || { echo "docker compose plugin missing" >&2; exit 1; }
  S true || { echo "sudo password rejected" >&2; exit 1; }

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
  install -d -m 700 "$HOME/.ssh"
  touch "$HOME/.ssh/authorized_keys"
  chmod 600 "$HOME/.ssh/authorized_keys"
  local key_body
  key_body=$(printf '%s' "$DEPLOY_PUBKEY" | awk '{print $2}')
  if grep -qF "$key_body" "$HOME/.ssh/authorized_keys"; then
    echo "already authorized"
  else
    # restrict: no pty, no forwarding. Commands and rsync still work.
    printf 'restrict %s\n' "$DEPLOY_PUBKEY" >> "$HOME/.ssh/authorized_keys"
    echo "added"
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
    listen 443 ssl http2;
    server_name $FQDN;

    ssl_certificate /etc/letsencrypt/live/$FQDN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$FQDN/privkey.pem;

    # The app (nuxt-security) sets CSP, HSTS and the other security headers itself.
    location / {
        proxy_pass http://127.0.0.1:$port;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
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
