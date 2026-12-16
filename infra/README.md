# Infrastructure validation runbook

Everything in this directory exists to turn "BLOCKED BY MISSING INFRASTRUCTURE"
into evidence. It does not add features, does not change enforcement, and does
not make the build production-ready on its own.

Two routes, both free:

| Route | Cost | What it closes |
|---|---|---|
| **A. GitHub Actions** (no account beyond GitHub) | $0 | Server PostgreSQL (major matched to the runner's `pg_dump`) + migrations + non-superuser role + enforced RLS + backup/restore drill; sidecars; mTLS; parser fuzzing — on every push |
| **B. One Always-Free VM** (Oracle Cloud) | $0 | The same, plus a long-lived host where the gateway, PostgreSQL, Vault, a TLS proxy, SoftHSM and rclone→R2 keep running so you can drive the real AI hosts against it |

What neither route can give you for free: a hardware HSM, a paid penetration
test, an SLA, multi-node failover, or point-in-time recovery. What CI does add is
a `pg_dump`/`pg_restore` drill that proves the schema, rows, migration checksums
and RLS policies survive a restore into a second empty database.

---

## Route A — no account, no VM

`.github/workflows/ci.yml` already does this, and it has run. The repository is
public at `github.com/shanawarahmad07-svg/ai-enforcement-gateway`; every push
runs:

- `postgres-rls` starts a `postgres:<major>` **container** whose major matches
  the runner's `pg_dump` (hosted runner images change Ubuntu and the preinstalled
  PostgreSQL client; a newer `pg_dump` emits `SET transaction_timeout = 0`, which
  an older server rejects), exports `PG_ADMIN_URL`, and runs
  `node scripts/validate-infra.ts pg` and `node scripts/pg-backup-drill.ts`. It
  creates a `gateway_owner` and a `gateway_app` role (the latter `NOBYPASSRLS`),
  runs every migration through the `pg` adapter, then proves that a pinned tenant
  sees only its own rows and that cross-tenant `UPDATE`/`DELETE` affect zero
  rows; the drill then dumps the source database, restores it into a second empty
  database and compares checksums, rows, RLS flags and policy counts.
  The result is committed so the proof is readable without a login:
  `evidence/infra-pg-ci.txt` (11/11 checks) and `evidence/infra-backup-ci.txt`
  (8/8 checks), with the client/server versions in
  `evidence/infra-pg-setup-ci.txt`. Checked-out local evidence files are deleted
  before the run so a skipped step records "NO EVIDENCE FILE" instead of
  committing stale local output as CI output.
- `infra-local` runs the secrets broker, the HTTP signer, the audit receiver, the
  mTLS listener and a syntax check of the egress template.
- `fuzz-smoke` runs 5,000 randomized parser iterations.

Artifacts are uploaded too, but downloading one requires a GitHub token, which is
why the PostgreSQL result is also committed.

Caveat, stated plainly: a service container is a real PostgreSQL server, but it
is not *your* deployment's server, its TLS settings, or its connection pooler.
It closes "never executed against a server" - not "validated in production".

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

## Zero-budget stack

Everything here is free at the scale this project needs. Nothing below requires
a paid tier, and none of it changes what the code does.

| Need | Free option | Catch |
|---|---|---|
| Persistent host | Oracle Cloud Always Free Ampere A1 (4 OCPU / 24 GB) | a card is required for identity verification (no charge); capacity is scarce in some regions |
| No card at all | run on your own PC and expose it with a free Cloudflare Tunnel (`cloudflared`) | the PC must stay on; tunnel gives public HTTPS without opening ports |
| PostgreSQL | the VM's own Postgres, or Neon free (0.5 GB) | free tiers pause or cap storage; back up before you rely on it |
| TLS | Caddy + Let's Encrypt | needs a real DNS name |
| Secrets | Vault OSS from `docker-compose.infra.yml`, or SOPS + age | Vault needs unsealing and a backup of its storage |
| Audit archive | Cloudflare R2 free (10 GB) or Backblaze B2 free (10 GB) | object-lock retention rules depend on the provider's plan |
| Provider | Gmail API with a service account, free quota | quota limits; a second provider still needs integration |
| Metrics | Grafana Cloud free (10k series, 14-day retention) or self-hosted Prometheus | free retention is short |
| SAST / dependencies | CodeQL and Dependabot, free on public repositories | no runtime coverage |
| Load / uptime | k6 OSS and UptimeRobot free | one region, no synthetic multi-step flows |
| Penetration test | none - self-test plus community review | this stays an open item; do not claim otherwise |

What is genuinely not free: a hardware HSM or certified KMS, an independent
penetration test, and 24/7 human on-call. Those are the three items a free stack
cannot substitute for, and they are the three a customer's security review will
ask about.

---

## Agent-host egress control

`infra/egress/` holds an nftables template for the **agent** host: default-drop
egress, DNS only to your resolver, NTP to the same host, and only the gateway's
address and port. It is what turns `coverage: UNPROTECTED` into a real control,
because it removes the agent's direct path to the provider.

```sh
sudo apt-get install -y nftables
GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 ADMIN_CIDR=203.0.113.5/32 sh apply.sh          # dry run
GATEWAY_IP=10.0.0.10 GATEWAY_PORT=8443 ADMIN_CIDR=203.0.113.5/32 APPLY=1 sh apply.sh  # install
sudo nft delete table inet aeg_egress                                                 # rollback
```

It filters `output` only, so applying it cannot lock you out of SSH. It has not
been run on a real network here; CI checks that the rendered ruleset parses.
Read `infra/egress/README.md` for the limits, especially CDN-fronted providers
and DNS exfiltration.

---

## What each check proves

`node scripts/validate-infra.ts <command>` writes `evidence/infra-<command>.txt`.

### `pg`

| Check | PASS means |
|---|---|
| adapter talks to a real server | the connection is a server PostgreSQL (major >= 16), not PGlite |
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

### Backup and restore drill

```sh
PG_ADMIN_URL=postgres://postgres:...@127.0.0.1:5432/postgres node scripts/pg-backup-drill.ts
```

Creates two throwaway databases, migrates the source with the same code the
gateway uses, seeds a row, dumps it (`pg_dump --format=custom`), restores into the
second database (`pg_restore --exit-on-error`), then compares migration
checksums, the seeded row, table count, RLS flags and policy count. Writes
`evidence/infra-backup.txt`; without `PG_ADMIN_URL` it reports SKIP. CI runs it
against the same PostgreSQL container as the `pg` check and commits the result as
`evidence/infra-backup-ci.txt`; the tool and server versions are recorded in the
evidence header. `pg_dump`/`pg_restore` must share the server's major: a 17.2
client against a 16.4 server fails with `unrecognized configuration parameter
"transaction_timeout"`, reproduced in `evidence/infra-backup-mismatch.txt`.

It proves a logical backup and restore. It does not prove WAL archiving,
point-in-time recovery, off-site retention, or a restore into another cluster.

### Monitoring configuration

`infra/observability/prometheus.yml` scrapes `/v1/admin/metrics/prometheus` with a
bearer token from a file; `aeg-alerts.yml` has three starter rules over metrics
that exist (`GatewayDown`, `ServerErrorRate`, `DecisionLatencyHigh`). Nothing has
been run against a collector here.

### Container image

```sh
docker build -t aeg:local .
docker run --rm -p 4180:4100 \
  -e GATEWAY_HOST=0.0.0.0 -e GATEWAY_PORT=4100 \
  -e GMAIL_MOCK_URL=http://127.0.0.1:4101 -e GMAIL_MOCK_TOKEN=dev-only \
  -e CREDENTIAL_PEPPER="$(openssl rand -hex 32)" aeg:local
```

Non-root uid 10001, production dependencies only, `/healthz` health check. CI
builds it, boots it and probes the endpoint. Tags publish it to GHCR.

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
6. **The egress template is reviewed, not deployed.** It has never filtered a
   real network here. CI only proves the rendered ruleset parses; whether your
   provider's CDN addresses survive the allowlist is a property of your
   network.

## Troubleshooting

- `pg` reports SKIP: `PG_ADMIN_URL` is unset. The check never silently falls back
  to PGlite.
- `secrets` cannot reach the broker: check `SECRETS_DIR` is readable by `aeg` and
  that `BROKER_TOKEN` is at least 16 characters.
- `evidence/infra-pg.local.json` holds the generated role passwords. It matches
  `.gitignore`'s `evidence/*.local.json`; do not commit it.
- Re-running any command is safe: roles are altered to the stored passwords,
  migrations verify checksums, and sidecars bind ephemeral ports.
