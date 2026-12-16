# Operations runbook

What to do when something is wrong, and how to do the routine jobs - key
rotation, restore, release, evidence collection. Every command here exists in
this repository and is exercised by a test or by CI unless the text says
otherwise. `DEVELOPMENT_STATUS.md` remains the authority on what is validated;
this file is the procedure, not a second claim list.

## Topology

A single host runs five processes, all supervised by systemd after
`infra/provision-ubuntu.sh`:

| Unit | Role | Listen |
|---|---|---|
| `aeg-gateway` | the control: auth, Cedar evaluation, tool execution, audit | `127.0.0.1:4100` (TLS/mTLS) |
| `aeg-issuer` | signs permissions; holds the issuer private key | `127.0.0.1:4200` |
| `aeg-secrets-broker` | serves the provider credential to the gateway only | `127.0.0.1:4300` |
| `aeg-signer-http` | signs with a file key or a PKCS#11 token | `127.0.0.1:4400` |
| `aeg-audit-receiver` | receives exported audit batches | `127.0.0.1:4500` |

PostgreSQL and the TLS proxy are containers (`infra/docker-compose.infra.yml`).
Nothing except SSH listens on a public interface. The agent host is separate and
is constrained by `infra/egress/`.

A single gateway process is the supported deployment. The database is the shared
state, but there is no leader election, no distributed rate limiter beyond the
database one, and no tested multi-node run. Do not run two gateways against one
database and call it high availability.

## Health

```sh
curl --cacert ca.crt --cert agent.crt --key agent.key https://gw.internal:4100/healthz
curl --cacert ca.crt --cert agent.crt --key agent.key https://gw.internal:4100/readyz
```

- `/healthz` answers when the process is up and reports `phase`.
- `/readyz` answers 200 only when the database answers and migrations are
  applied. A failing `/readyz` with a healthy `/healthz` is almost always the
  database or the secrets provider, not the gateway logic.

Both are unauthenticated by design. Behind proxy TLS termination they only answer
peers inside `TRUSTED_PROXY_CIDRS`.

## Routine operations

```sh
systemctl status aeg-gateway --no-pager
journalctl -u aeg-gateway -n 200 --no-pager
sudo systemctl restart aeg-gateway
```

Logs are one JSON object per line. The fields worth alerting on are
`level`, `message`, and the `reason_code` on decisions.

Config changes need a restart; policy and schema are loaded at startup by design,
so a syntax error fails the start rather than half-applying.

## Credential and key rotation

### Agent or administrator credential

```sh
curl ... -X POST https://gw.internal:4100/v1/admin/agents/<agent_id>/credentials/<credential_id>/revoke
curl ... -X POST https://gw.internal:4100/v1/admin/admin-credentials/<credential_id>/revoke
```

Issue the replacement first, deploy it, then revoke the old one. Revocation is
checked before execution, including on a replay.

### Credential pepper

The pepper hashes stored credentials; rotating it does not require reissuing
them if you keep the previous value for one lifetime.

1. Generate a new value of at least 32 characters.
2. Set `CREDENTIAL_PEPPER` to the new value and `CREDENTIAL_PEPPER_PREVIOUS` to
   the old one. Restart.
3. Each credential rehashes on its next successful use. Watch `last_used_at`.
4. After every active credential has rehashed - or after the longest credential
   lifetime - remove `CREDENTIAL_PEPPER_PREVIOUS` and restart.

Removing the previous pepper earlier locks out every credential that has not yet
been used. That is fail-closed, not corrupt, but it is an outage.

### Permission issuer key

1. Generate a new keypair with a new id:
   `node scripts/issue-permission.ts init --key-id issuer-2026-12 --private-key /secure/new.pem --public-keys ./config/public-keys.json`
2. Register the public half so the gateway trusts it:
   `POST /v1/admin/issuer-keys` with `key_id` and the base64 `public_key`.
3. Point the issuer at the new key and issue new permissions with it.
4. `POST /v1/admin/issuer-keys/<old_id>/retire` - retired keys verify existing
   permissions but are not used for new ones.
5. After every permission signed by the old key has expired,
   `POST /v1/admin/issuer-keys/<old_id>/revoke`. Revoked keys fail closed
   immediately, so do not revoke early unless the key is compromised.

If the key is compromised, skip to step 5 for the old key, revoke every
permission it signed (`POST /v1/admin/permissions/<id>/revoke`), and audit the
`permission.revoke` and `issuer_key.revoke` entries.

### Decision signing key

Every response is signed with the Ed25519 key in `DECISION_SIGNING_KEY_PATH`.
SDKs pin the matching key id and fail closed on an unexpected one. Rotation is a
coordinated change: distribute the new public key to clients first, then swap the
private key and restart. A client that has not been updated will reject valid
decisions - by design.

## Ambiguous provider outcomes

An execution that timed out or whose provider response could not be interpreted
is recorded `UNKNOWN` and is never retried blindly.

```sh
curl ... 'https://gw.internal:4100/v1/admin/operations?status=UNKNOWN'
```

Reconcile against the provider (for email: the sent folder) and record the
outcome. Retrying without reconciling is how duplicate email happens.

## Restore

Backups are logical: `pg_dump --format=custom`. The drill that proves the
procedure is `scripts/pg-backup-drill.ts`; it creates the source, dumps, restores
into a second database and compares migration checksums, a seeded row, table
count, RLS flags and policy count.

To restore a real backup:

```sh
createdb aeg_restore
pg_restore --no-owner --no-privileges --exit-on-error --dbname aeg_restore backup.pgc
psql aeg_restore -c 'SELECT version, checksum FROM schema_migrations ORDER BY version'
```

Then compare that output with `db/migrations/` checksums, point `DATABASE_URL` at
`aeg_restore`, start the gateway and check `/readyz`. Migrations are forward-only:
rolling back a release is redeploying the previous tag, but rolling back a
**schema** is a restore, not a downgrade.

Not covered: WAL archiving, point-in-time recovery, a restore into a different
cluster, and off-site retention. Those need a provider and a practice run; until
then, treat a backup as unproven infrastructure rather than a recovery plan.

## Release and rollback

```sh
git tag -a v0.10.1 -m "0.10.1"
git push origin v0.10.1
```

The tag re-runs typecheck and the full suite, then publishes the zip,
`SHA256SUMS.txt`, a CycloneDX SBOM and a GHCR image. If the tests fail, no
release exists. Verify a downloaded archive with
`sha256sum -c SHA256SUMS.txt` before deploying it.

Rollback is redeploying the previous tag **and** restoring the database snapshot
taken before the upgrade if the new version applied a migration. Take the dump
first:

```sh
pg_dump --format=custom --no-owner --file before-$(date +%F).pgc "$DATABASE_URL"
```

## Evidence collection

```sh
node scripts/validate-infra.ts all      # writes evidence/infra-*.txt
node scripts/pg-backup-drill.ts         # needs PG_ADMIN_URL
node scripts/fuzz-parsers.ts 10000      # writes evidence/fuzz.txt
node scripts/benchmark.ts
npm test                                # writes nothing; capture stdout
```

A check whose dependency is missing reports SKIP. Never paste a SKIP into a
status document as a pass.

## What this runbook does not give you

No 24/7 on-call, no SLA, no multi-region failover, no proven point-in-time
recovery, no hardware key custody, and no independent penetration test. Those are
the items a security review will ask about, and none of them can be closed by a
document.
