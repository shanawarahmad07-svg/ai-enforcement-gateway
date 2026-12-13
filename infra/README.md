# Infrastructure validation runbook

Everything in this directory exists to turn "BLOCKED BY MISSING INFRASTRUCTURE"
into evidence. It does not add features, does not change enforcement, and does
not make the build production-ready on its own.

Two routes, both free:

| Route | Cost | What it closes |
|---|---|---|
| **A. GitHub Actions** (no account beyond GitHub) | $0 | Server PostgreSQL 16 + migrations + non-superuser role + enforced RLS; sidecars; mTLS; parser fuzzing — on every push, archived as artifacts |
| **B. One Always-Free VM** (Oracle Cloud) | $0 | The same, plus a long-lived host where the gateway, PostgreSQL, Vault, a TLS proxy, SoftHSM and rclone→R2 keep running so you can drive the real AI hosts against it |

What neither route can give you for free: a hardware HSM, a paid penetration
test, an SLA, multi-node failover, or a production-grade backup/restore drill.

---

## Route A — no account, no VM

`.github/workflows/ci.yml` already does this. Initialize git if needed
(`git init && git add . && git commit -m "initial"`), push the repository to
GitHub, and the `postgres-rls`, `infra-local` and `fuzz-smoke` jobs run:

- `postgres-rls` starts a `postgres:16` **service container**, exports
  `PG_ADMIN_URL`, and runs `node scripts/validate-infra.ts pg`. It creates a
  `gateway_owner` and a `gateway_app` role (the latter `NOBYPASSRLS`), runs every
  migration through the `pg` adapter, then proves that a pinned tenant sees only
  its own rows and that cross-tenant `UPDATE`/`DELETE` affect zero rows.
- `infra-local` runs the secrets broker, the HTTP signer, the audit receiver and
  the mTLS listener checks.
- `fuzz-smoke` runs 5,000 randomized parser iterations.

Every job uploads `evidence/infra-*.txt` as an artifact. Download it and the
claims in `DEVELOPMENT_STATUS.md` have a dated, reproducible source.

Caveat, stated plainly: a service container is a real PostgreSQL server, but it
is not *your* deployment's server, its TLS settings, or its connection pooler.
It closes "never executed against a server" — not "validated in production".

---

## Route B — one Always-Free VM

### 1. Create the VM

Oracle Cloud → Always Free → Ampere A1 (4 OCPU / 24 GB) or the AMD micro shape.
Ubuntu 24.04. Add the public key from `~/.ssh/aeg_infra.pub`:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIaNBDA32JoXQJoPhn+FhrGR3oAQzw6QgZBJ5y/Z5Kxc aeg-infra
```

If Oracle answers "out of capacity", try another availability domain; that error
is normal on the free ARM shape and is the only step that needs you.

### 2. Provision

```bash
git clone <your repo> && cd ai-enforcement-gateway
sudo bash infra/provision-ubuntu.sh
```

The script is idempotent and:

- installs Node 24, Docker, rclone, SoftHSM2, OpenSC, ufw, postgresql-client;
- adds 2 GB swap (the 1 GB AMD shape OOMs during migrations);
- creates the `aeg` service user and `/opt/aeg/{secrets,keys,pki,data,audit-inbox}`
  at mode 0600;
- generates every secret the gateway needs **once** and never overwrites them:
  `CREDENTIAL_PEPPER`, `GMAIL_MOCK_TOKEN`, `ADMIN_BOOTSTRAP_TOKEN`
  (`adm_<uuid>_<secret>` format), `AUDIT_EXPORT_SECRET`, broker/signer/issuer
  tokens, and the PostgreSQL role passwords;
- generates the Ed25519 decision key, the issuer key and
  `public-keys.json` (base64 SPKI DER, the format the gateway verifies);
- imports the issuer key into a SoftHSM token as `aeg-issuer` (reports, rather
  than hides, a module that cannot do Ed25519);
- copies the repo to `/opt/aeg/app` and runs `npm ci`;
- writes `/opt/aeg/gateway.env` (production profile), `/opt/aeg/issuer.env` and
  `/etc/default/aeg-infra`, all mode 0600;
- starts `aeg-secrets-broker`, `aeg-signer-http` and `aeg-audit-receiver` as
  systemd services with `ProtectSystem=strict` and no new privileges;
- enables ufw with SSH inbound only.

### 3. Start PostgreSQL and validate

```bash
printf 'PG_ADMIN_PASSWORD=%s\n' "$(sudo cat /opt/aeg/secrets/PG_ADMIN_PASSWORD)" > /opt/aeg/infra.env
sudo chmod 600 /opt/aeg/infra.env
cd /opt/aeg/app
sudo docker compose -f infra/docker-compose.infra.yml --env-file /opt/aeg/infra.env up -d

sudo -u aeg env HOME=/home/aeg \
  PG_ADMIN_URL="postgres://postgres:$(sudo cat /opt/aeg/secrets/PG_ADMIN_PASSWORD)@127.0.0.1:5432/postgres" \
  bash -lc 'cd /opt/aeg/app && node scripts/validate-infra.ts all'
```

Evidence lands in `/opt/aeg/app/evidence/infra-*.txt`.

### 4. Start the gateway against it

```bash
sudo -u aeg env $(cat /opt/aeg/gateway.env | grep -v '^#') node /opt/aeg/app/src/server.ts
node /opt/aeg/app/src/gmailMock.ts        # separate terminal, development only
```

The production profile refuses to start without TLS, mTLS, `DATABASE_URL`, a
non-env secrets provider and a decision key — which is why the script generates
all of them before printing the next steps. The listener requires a client
certificate from the generated CA:

```bash
curl --cacert /opt/aeg/pki/ca.crt \
  --cert /opt/aeg/pki/client.crt --key /opt/aeg/pki/client.key \
  https://127.0.0.1:4100/healthz
```

---

## What each check proves

`node scripts/validate-infra.ts <command>` writes `evidence/infra-<command>.txt`.

### `pg`

| Check | PASS means |
|---|---|
| adapter talks to a real server | the connection is PostgreSQL 16, not PGlite |
| application role is not a superuser and cannot bypass RLS | `current_user` is `gateway_app` with `is_superuser=off`, `rolbypassrls=false` |
| RLS is enabled and forced on every tenant table | `relrowsecurity` and `relforcerowsecurity` are both true |
| unpinned context is permissive by design | documented behaviour: global admin paths see all rows |
| a pinned tenant sees only its own rows | `aeg.tenant_id` scoping is enforced by the database |
| cross-tenant update/delete affect zero rows | writes are blocked, not just filtered |
| every migration is applied / second startup verifies checksums | checksummed migrations work on server PostgreSQL |

The generated `gateway.env` connects as `gateway_owner` because the gateway runs
migrations at startup; that role is non-superuser and the tables use `FORCE ROW
LEVEL SECURITY`, so the owner is still policed. The harness additionally proves a
`NOBYPASSRLS` `gateway_app` role for deployments that run migrations separately.

`PG_ADMIN_URL` must be an administrative role that can `CREATE ROLE` and
`CREATE DATABASE`; this is why the CI service container and the VM's `postgres`
superuser work. A restricted free-tier role that cannot create either will FAIL
the check rather than report a pass.

### `secrets`

The gateway's `SECRETS_PROVIDER=http` contract against a real broker:
value retrieval, absent secret, wrong bearer token, full required-secret load,
and **revocation failing closed** (delete the secret → startup refuses).

### `signer`

`POST {payload}` → 86-character base64url Ed25519 signature, verified against the
issuer public key; a tampered payload and a wrong bearer token are rejected. The
issuer process holds no private key.

### `audit-export`

`exportAuditBatch` → receiver: HMAC over `canonicalJson`, freshness window,
nonce replay → 409, tampered batch → 401, stale batch → 401 even with a valid
HMAC, checkpoint advanced only after acknowledgement, append-only spool written.

### `mtls`

Real X.509 chain: client certificate from the trusted CA accepted; no
certificate rejected before the handler; certificate from another CA rejected.

---

## Optional add-ons

### Real Vault instead of the file backend

```bash
sudo docker compose -f infra/docker-compose.infra.yml --env-file /opt/aeg/infra.env --profile vault up -d
# store one secret per key under secret/aeg/<NAME>, then:
sudo systemctl edit aeg-secrets-broker   # BROKER_BACKEND=vault, VAULT_ADDR, VAULT_TOKEN
sudo systemctl restart aeg-secrets-broker
node scripts/validate-infra.ts secrets
```

Vault dev mode is in-memory and unsealed. It proves the adapter; it is not a
Vault deployment.

### TLS proxy path (`TRUST_PROXY_TLS_TERMINATION=true`)

The default `gateway.env` terminates TLS in-process, so swap those four lines
before starting the proxy path: remove `TLS_CERT_PATH`, `TLS_KEY_PATH`,
`TLS_CA_PATH` and `MTLS_REQUIRED`, and add

```bash
TRUST_PROXY_TLS_TERMINATION=true
TRUSTED_PROXY_CIDRS=127.0.0.1/32,172.16.0.0/12
AUDIT_EXPORT_URL=https://127.0.0.1:8444/ingest
```

Then:

```bash
node scripts/validate-infra.ts pki          # writes infra/pki
sudo docker compose -f infra/docker-compose.infra.yml --env-file /opt/aeg/infra.env --profile proxy up -d
PROXY_URL=https://127.0.0.1:8443 node scripts/validate-infra.ts mtls
```

Caddy terminates TLS, requires a client certificate from `ca.crt`, and forwards
`X-Forwarded-Proto`; the gateway only believes that header from
`TRUSTED_PROXY_CIDRS`. The compose `proxy` profile uses Linux host networking,
with Caddy bound to `127.0.0.1:8443/8444`, so it can reach the loopback-bound
gateway without exposing a new interface; on Docker Desktop, bind the gateway to
a private address reachable from the container instead. With `PROXY_URL` set,
`mtls` also proves the proxy accepts a mutually authenticated request and rejects
a client with no certificate.

### Immutable audit archive (R2 object lock)

```bash
rclone config            # type=s3, provider=Cloudflare, endpoint=https://<account>.r2.cloudflarestorage.com
R2_REMOTE=aeg-r2 R2_BUCKET=aeg-audit AUDIT_STORE_DIR=/opt/aeg/audit-inbox \
  infra/r2-sync.sh --verify
```

`--verify` deletes a stored object and **fails if the deletion succeeds**. Use a
bucket created with object lock enabled; it cannot be turned on later.

### External metrics collector

Point Grafana Alloy (or any Prometheus) at the authenticated scrape endpoint with
an admin credential that has `metrics:read`:

```alloy
prometheus.scrape "aeg" {
  targets    = [{ __address__ = "127.0.0.1:4100", __scheme__ = "https" }]
  metrics_path = "/v1/admin/metrics/prometheus"
  authorization { type = "Bearer"; credentials = "<admin token>" }
  tls_config { ca_file = "/opt/aeg/pki/ca.crt" }
  forward_to = [prometheus.remote_write.cloud.receiver]
}
```

This is the one add-on with no automated check: ingestion depends on a vendor
account. Until it runs, describe metrics as "exposed and scrapeable", not
"exported to a collector".

---

## Truth limits

1. **The `pkcs11` signer backend is not validated.** The code path exists and
   refuses to start without a token, but no run here signed through SoftHSM.
   `infra/signer-http` reports `hsm_validated: false` on purpose. Until that
   flips, HSM/KMS remains BLOCKED.
2. **SoftHSM is software, not an HSM.** Importing a key into it does not create a
   hardware root of trust.
3. **Free tiers pause.** Supabase pauses idle projects; Oracle reclaims long-idle
   instances; Grafana Cloud retains 14 days. Collect evidence when you need it.
4. **Never use production secrets here.** Everything generated by
   `provision-ubuntu.sh` is for validation. Use synthetic data.
5. **A green run is not an audit.** It proves specific controls executed against
   specific software. It does not prove the deployment, the network path, or the
   operator's process.

## Troubleshooting

- `pg` reports SKIP: `PG_ADMIN_URL` is unset. The check never silently falls back
  to PGlite.
- `secrets` cannot reach the broker: check `SECRETS_DIR` is readable by `aeg` and
  that `BROKER_TOKEN` is at least 16 characters.
- `evidence/infra-pg.local.json` holds the generated role passwords. It matches
  `.gitignore`'s `evidence/*.local.json`; do not commit it.
- Re-running any command is safe: roles are altered to the stored passwords,
  migrations verify checksums, and sidecars bind ephemeral ports.
