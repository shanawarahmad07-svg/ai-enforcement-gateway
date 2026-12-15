#!/usr/bin/env bash
#
# Provisions an Ubuntu 24.04 host for AI Enforcement Gateway infrastructure
# validation. Idempotent: re-running it does not regenerate existing secrets,
# keys or certificates, and does not overwrite an existing app checkout's
# generated files.
#
#   sudo bash infra/provision-ubuntu.sh
#
# It installs Node 24, Docker, rclone, SoftHSM2 and the OpenSC tools; creates a
# dedicated `aeg` user; generates every secret and key the gateway needs into
# /opt/aeg (mode 0600); copies this repository to /opt/aeg/app; starts the
# secrets broker, HTTP signer and audit receiver as systemd services; and writes
# a production-profile environment file.
#
# It does NOT create cloud accounts, does not open inbound ports beyond SSH, and
# does not start the PostgreSQL container (that is one command, printed at the
# end, so you can see what runs).

set -Eeuo pipefail

APP_USER="${AEG_USER:-aeg}"
APP_ROOT=/opt/aeg
APP_DIR="$APP_ROOT/app"
SECRETS_DIR="$APP_ROOT/secrets"
KEYS_DIR="$APP_ROOT/keys"
PKI_DIR="$APP_ROOT/pki"
DATA_DIR="$APP_ROOT/data"
INBOX_DIR="$APP_ROOT/audit-inbox"
ENV_FILE=/etc/default/aeg-infra
ISSUER_KEY_ID="${ISSUER_KEY_ID:-dev-issuer-1}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"

log()  { printf '\n=== %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root (sudo bash infra/provision-ubuntu.sh)"
command -v apt-get >/dev/null || die "this script targets Debian/Ubuntu"

rand() { openssl rand -base64 "${1:-32}" | tr '+/' '-_' | tr -d '='; }

log "Base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl jq openssl rsync \
  postgresql-client rclone softhsm2 opensc ufw systemd-timesyncd
systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || warn "timesyncd not started; signature/TLS checks need a correct clock"

log "Node.js 24"
need_node=1
if command -v node >/dev/null; then
  major="$(node -p 'process.versions.node.split(".")[0]')"
  [ "$major" -ge 24 ] && need_node=0
fi
if [ "$need_node" -eq 1 ]; then
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash - >/dev/null
  apt-get install -y -qq nodejs
fi
node --version
npm --version

log "Docker"
if ! command -v docker >/dev/null; then
  apt-get install -y -qq docker.io docker-compose-v2
fi
systemctl enable --now docker >/dev/null 2>&1 || warn "docker service not started"

log "Swap (small hosts OOM during migrations and the test suite)"
if ! swapon --show | grep -q .; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  echo "2 GB swap enabled"
else
  echo "swap already present"
fi

log "Service user and directories"
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "/home/$APP_USER" --shell /usr/sbin/nologin "$APP_USER"
fi
install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$SECRETS_DIR" "$KEYS_DIR" "$DATA_DIR"
install -d -m 0755 -o "$APP_USER" -g "$APP_USER" "$APP_ROOT" "$PKI_DIR" "$INBOX_DIR"

log "Secrets (generated once, never overwritten)"
umask 077
ensure_secret() {
  local name="$1" value="$2"
  if [ -s "$SECRETS_DIR/$name" ]; then
    echo "  $name: kept"
  else
    printf '%s\n' "$value" > "$SECRETS_DIR/$name"
    echo "  $name: generated"
  fi
}
ADMIN_TOKEN="adm_$(cat /proc/sys/kernel/random/uuid)_$(rand 32)"
ensure_secret CREDENTIAL_PEPPER "$(rand 32)"
ensure_secret GMAIL_MOCK_TOKEN "$(rand 32)"
ensure_secret ADMIN_BOOTSTRAP_TOKEN "$ADMIN_TOKEN"
ensure_secret AUDIT_EXPORT_SECRET "$(rand 48)"
ensure_secret BROKER_TOKEN "$(rand 32)"
ensure_secret SIGNER_TOKEN "$(rand 32)"
ensure_secret ISSUER_API_TOKEN "$(rand 32)"
ensure_secret PG_ADMIN_PASSWORD "$(rand 24)"
ensure_secret PG_OWNER_PASSWORD "$(rand 24)"
ensure_secret PG_APP_PASSWORD "$(rand 24)"
ensure_secret SOFTHSM_PIN "$(rand 12)"
ensure_secret SOFTHSM_SO_PIN "$(rand 12)"
chown "$APP_USER:$APP_USER" "$SECRETS_DIR"/*
chmod 600 "$SECRETS_DIR"/*

log "Ed25519 keys"
if [ ! -s "$KEYS_DIR/decision-private.pem" ]; then
  openssl genpkey -algorithm ED25519 -out "$KEYS_DIR/decision-private.pem"
  openssl pkey -in "$KEYS_DIR/decision-private.pem" -pubout -out "$KEYS_DIR/decision-public.pem"
  echo "  decision key: generated"
fi
if [ ! -s "$KEYS_DIR/issuer-private.pem" ]; then
  openssl genpkey -algorithm ED25519 -out "$KEYS_DIR/issuer-private.pem"
  openssl pkey -in "$KEYS_DIR/issuer-private.pem" -pubout -out "$KEYS_DIR/issuer-public.pem"
  echo "  issuer key: generated"
fi
chown "$APP_USER:$APP_USER" "$KEYS_DIR"/*
chmod 600 "$KEYS_DIR"/*

PUBKEY_B64="$(openssl pkey -in "$KEYS_DIR/issuer-public.pem" -pubout -outform DER | base64 -w0)"
printf '{"%s":"%s"}\n' "$ISSUER_KEY_ID" "$PUBKEY_B64" > "$KEYS_DIR/public-keys.json"
chown "$APP_USER:$APP_USER" "$KEYS_DIR/public-keys.json"
chmod 600 "$KEYS_DIR/public-keys.json"
echo "  public-keys.json: written for $ISSUER_KEY_ID"

log "SoftHSM2 (software PKCS#11 token for the signer's pkcs11 backend)"
PIN="$(cat "$SECRETS_DIR/SOFTHSM_PIN")"
SO_PIN="$(cat "$SECRETS_DIR/SOFTHSM_SO_PIN")"
install -d -m 0770 -o "$APP_USER" -g "$APP_USER" /var/lib/softhsm/tokens
if softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *AEG'; then
  echo "  token AEG: already initialised"
else
  if softhsm2-util --init-token --free --label AEG --so-pin "$SO_PIN" --pin "$PIN" >/dev/null 2>&1; then
    echo "  token AEG: initialised"
  else
    warn "SoftHSM token initialisation failed; the pkcs11 signer backend stays unavailable"
  fi
fi
if softhsm2-util --show-slots 2>/dev/null | grep -q 'Label: *AEG'; then
  if softhsm2-util --import "$KEYS_DIR/issuer-private.pem" --token AEG --label aeg-issuer --id 01 --pin "$PIN" >/dev/null 2>&1; then
    echo "  issuer key: imported into token as 'aeg-issuer'"
  else
    warn "Ed25519 import into SoftHSM failed (module support varies); the file signer backend still works"
  fi
fi

log "Application checkout"
if ! command -v rsync >/dev/null; then apt-get install -y -qq rsync; fi
if [ "$REPO_DIR" = "$APP_DIR" ]; then
  echo "  running from the installed checkout; skipping copy"
else
  install -d -m 0755 -o "$APP_USER" -g "$APP_USER" "$APP_DIR"
  rsync -a --delete \
    --exclude node_modules --exclude .git --exclude .data \
    --exclude 'evidence/*.local.json' --exclude '.env' \
    --exclude 'config/agents.json' \
    --exclude 'infra/pki' --exclude 'infra/.env' --exclude 'infra/.local' \
    "$REPO_DIR"/ "$APP_DIR"/
  chown -R "$APP_USER:$APP_USER" "$APP_DIR"
fi
sudo -u "$APP_USER" env HOME="/home/$APP_USER" bash -c "cd '$APP_DIR' && npm ci --include=dev --no-audit --no-fund" >/dev/null
echo "  dependencies installed"

log "Validation PKI (throwaway; replace with your own CA)"
if [ -s "$PKI_DIR/server.crt" ] && [ -s "$PKI_DIR/server.key" ]; then
  echo "  PKI already present"
else
  sudo -u "$APP_USER" env HOME="/home/$APP_USER" bash -c \
    "cd '$APP_DIR' && node --input-type=module -e \"import('./infra/pki.ts').then((m) => { const p = m.generatePki('$PKI_DIR'); console.log('  generated ' + p.serverCert); })\""
fi
chown -R "$APP_USER:$APP_USER" "$PKI_DIR"
chmod 600 "$PKI_DIR"/*

log "Environment files"
broker_token="$(cat "$SECRETS_DIR/BROKER_TOKEN")"
signer_token="$(cat "$SECRETS_DIR/SIGNER_TOKEN")"
issuer_token="$(cat "$SECRETS_DIR/ISSUER_API_TOKEN")"
owner_pw="$(cat "$SECRETS_DIR/PG_OWNER_PASSWORD")"
app_pw="$(cat "$SECRETS_DIR/PG_APP_PASSWORD")"

cat > "$ENV_FILE" <<EOF
# AI Enforcement Gateway infrastructure services. Mode 0600, root-owned.
SECRETS_DIR=$SECRETS_DIR
BROKER_BACKEND=file
BROKER_HOST=127.0.0.1
BROKER_PORT=4300
BROKER_TOKEN=$broker_token
BROKER_ALLOWED=CREDENTIAL_PEPPER,GMAIL_MOCK_TOKEN,ADMIN_BOOTSTRAP_TOKEN,AUDIT_EXPORT_SECRET
SIGNER_HOST=127.0.0.1
SIGNER_PORT=4400
SIGNER_TOKEN=$signer_token
SIGNER_KEY_PATH=$KEYS_DIR/issuer-private.pem
RECEIVER_HOST=127.0.0.1
RECEIVER_PORT=4500
AUDIT_STORE_DIR=$INBOX_DIR
SIGNER_PKCS11_PIN=
EOF
printf 'AUDIT_EXPORT_SECRET=%s\n' "$(cat "$SECRETS_DIR/AUDIT_EXPORT_SECRET")" >> "$ENV_FILE"
chmod 600 "$ENV_FILE"

cat > "$APP_ROOT/gateway.env" <<EOF
# Production-profile gateway environment. Started by aeg-gateway.service;
# run it by hand for a one-off check with:
#   sudo -u $APP_USER env \$(cat /opt/aeg/gateway.env) node /opt/aeg/app/src/server.ts
APP_ENV=production
GATEWAY_HOST=127.0.0.1
GATEWAY_PORT=4100
DATABASE_URL=postgres://gateway_owner:$owner_pw@127.0.0.1:5432/aeg
DATABASE_SSL=false
SECRETS_PROVIDER=http
SECRETS_HTTP_URL=http://127.0.0.1:4300/v1/secrets
SECRETS_HTTP_TOKEN=$broker_token
GMAIL_MOCK_URL=http://127.0.0.1:4101
AGENT_REGISTRY_PATH=$APP_DIR/config/agents.json
PERMISSION_PUBLIC_KEYS_PATH=$KEYS_DIR/public-keys.json
INTEGRATIONS_PATH=$APP_DIR/config/integrations.json
AGENT_AUTH_REQUIRE_SIGNED=true
REQUIRE_CREDENTIAL_EXPIRY=true
ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS=900
RATE_LIMIT_BACKEND=database
AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE=60
RETENTION_INTERVAL_SECONDS=3600
TLS_CERT_PATH=$PKI_DIR/server.crt
TLS_KEY_PATH=$PKI_DIR/server.key
MTLS_REQUIRED=true
TLS_CA_PATH=$PKI_DIR/ca.crt
DECISION_SIGNING_KEY_PATH=$KEYS_DIR/decision-private.pem
EOF
chmod 600 "$APP_ROOT/gateway.env"

cat > "$APP_ROOT/issuer.env" <<EOF
APP_ENV=production
ISSUER_KEY_ID=$ISSUER_KEY_ID
ISSUER_HOST=127.0.0.1
ISSUER_PORT=4200
ISSUER_API_TOKEN=$issuer_token
ISSUER_SIGNER_URL=http://127.0.0.1:4400
ISSUER_SIGNER_TOKEN=$signer_token
PERMISSION_PUBLIC_KEYS_PATH=$KEYS_DIR/public-keys.json
EOF
chmod 600 "$APP_ROOT/issuer.env"
chown "$APP_USER:$APP_USER" "$APP_ROOT/gateway.env" "$APP_ROOT/issuer.env"

log "systemd services"
# write_unit <name> <description> <entry> <rw path> <env file> [extra After=]
write_unit() {
  local name="$1" description="$2" entry="$3" rw_path="$4" env_file="$5" after="${6:-network-online.target}"
  cat > "/etc/systemd/system/$name.service" <<EOF
[Unit]
Description=$description
After=$after
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_USER
WorkingDirectory=$APP_DIR
EnvironmentFile=$env_file
ExecStart=$(command -v node) $APP_DIR/$entry
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectClock=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
UMask=0077
ReadWritePaths=$rw_path

[Install]
WantedBy=multi-user.target
EOF
}
write_unit aeg-secrets-broker "AI Enforcement Gateway secrets broker" "infra/secrets-broker/server.mjs" "$DATA_DIR" "$ENV_FILE"
write_unit aeg-signer-http "AI Enforcement Gateway permission signer" "infra/signer-http/server.mjs" "$DATA_DIR" "$ENV_FILE"
write_unit aeg-audit-receiver "AI Enforcement Gateway audit export receiver" "infra/audit-receiver/server.mjs" "$INBOX_DIR" "$ENV_FILE"
# The gateway itself is supervised too: it is the control, so an unattended
# crash must not leave the host silently unprotected.
write_unit aeg-issuer "AI Enforcement Gateway issuer" "src/issuerServer.ts" "$DATA_DIR" \
  "$APP_ROOT/issuer.env" "network-online.target aeg-signer-http.service"
write_unit aeg-gateway "AI Enforcement Gateway" "src/server.ts" "$DATA_DIR" \
  "$APP_ROOT/gateway.env" "network-online.target postgresql.service aeg-secrets-broker.service"
systemctl daemon-reload
systemctl enable --now aeg-secrets-broker aeg-signer-http aeg-audit-receiver aeg-issuer aeg-gateway >/dev/null 2>&1 \
  || warn "one or more services failed to start; inspect with: systemctl status aeg-*"

log "Firewall"
ufw --force default deny incoming >/dev/null
ufw --force default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw --force enable >/dev/null
echo "inbound: SSH only (gateway/proxy/PG ports are loopback-bound)"

log "Done"
cat <<EOF

Next steps, in order:

  1. Start PostgreSQL, then (re)start the gateway:
       printf 'PG_ADMIN_PASSWORD=%s\n' "\$(cat $SECRETS_DIR/PG_ADMIN_PASSWORD)" > $APP_ROOT/infra.env
       chmod 600 $APP_ROOT/infra.env
       cd $APP_ROOT/app && sudo docker compose -f infra/docker-compose.infra.yml --env-file $APP_ROOT/infra.env up -d
       sudo systemctl restart aeg-gateway
       sudo systemctl status aeg-gateway --no-pager

  2. Run every reachable check (the pg check needs the admin URL):
       sudo -u $APP_USER env HOME=/home/$APP_USER \\
         PG_ADMIN_URL="postgres://postgres:\$(sudo cat $SECRETS_DIR/PG_ADMIN_PASSWORD)@127.0.0.1:5432/postgres" \\
         bash -lc "cd $APP_DIR && node scripts/validate-infra.ts all"

  3. Evidence lands in $APP_DIR/evidence/infra-*.txt

  4. Create an agent identity once the database is up:
       sudo -u $APP_USER env HOME=/home/$APP_USER bash -lc \\
         "cd $APP_DIR && node scripts/credential.ts init"

Secrets:  $SECRETS_DIR   (mode 0600)
Keys:     $KEYS_DIR      (mode 0600)
PKI:      $PKI_DIR       (throwaway; replace with your CA before production)
Env:      $APP_ROOT/gateway.env, $APP_ROOT/issuer.env, $ENV_FILE
EOF
