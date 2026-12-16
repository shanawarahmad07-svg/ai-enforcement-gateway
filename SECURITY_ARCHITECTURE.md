# Security Architecture — Phase 10

Last updated: 2026-12-12

This document describes the credential, identity, policy, production-hardening and observability controls implemented through Phase 10, the migration path from earlier phases, and the limits that remain. Every "tested" claim below is backed by an automated test in `test/phase3.identity.test.ts`, `test/phase4.hardening.test.ts`, `test/phase5.hardening.test.ts`, `test/phase6.sdk.test.ts`, `test/phase7.mcpStdio.test.ts`, `test/phase8.supervision.test.ts`, `test/phase9.operations.test.ts`, `test/phase9.console.test.ts`, `test/phase10.cedar.test.ts`, `test/phase11.signedDecisions.test.ts`, `test/phase12.retry.test.ts`, `test/phase13.telemetry.test.ts`, `test/phase14.adversarial.test.ts` or an existing suite. See [Test evidence](#test-evidence).

> **Status: NOT production ready.** The controls here close several concrete weaknesses, but the remaining limitations are real, and several of them require external infrastructure this environment does not provide. Do not describe this build as production-ready. The per-limitation classification is in `REMEDIATION_PLAN.md`.

---

## 1. Scope

Phase 3 replaces long-lived, unscoped static secrets with:

1. **Agent identities and scoped credentials.** Each credential is a distinct secret, stored only as a peppered hash, with scopes, optional expiry, revocation and last-used tracking. A request is bound to the credential's `agent_id` and `org_id`.
2. **Optional proof-of-possession request signing.** Ed25519 signatures over method, path, timestamp, nonce and body hash, with a replay window and a single-use nonce.
3. **Issuer key lifecycle.** Issuer public keys are stored with `kid`, status (`active` / `retired` / `revoked`) and validity windows. Rotation no longer invalidates legitimate unexpired permissions; revocation takes effect immediately.
4. **Scoped administrator identities.** The single `ADMIN_KEY` is gone. Administrator credentials have explicit scopes, optional expiry, revocation, per-credential rate limiting and authentication-failure logging.
5. **A secrets-provider abstraction.** `env`, `file` and `http` providers are implemented. Startup validation rejects missing or short secrets and never echoes secret values.

The enforcement semantics from Phase 2 remain: signed permission record, Cedar policy evaluation, idempotency ledger, write-ahead audit, and one enforcement service for HTTP and MCP.

Phase 4 adds the production controls that Phase 3 left as operational notes:

1. **A fail-closed production profile** that refuses to start unless signed agent auth, credential expiry, a server database, a non-`env` secrets source, TLS or trusted-proxy termination, a database rate-limit backend, a short bootstrap window and no `ADMIN_KEY` are all satisfied.
2. **Tenant-scoped administrators** enforced on every admin route.
3. **A tamper-evident administrator audit chain**, separate from the enforcement chain.
4. **Dual-pepper credential rotation** with rehash-on-authentication.
5. **A shared PostgreSQL rate limiter** for multi-replica deployments.
6. **Versioned, checksummed, transactional migrations.**
7. **Write-ahead ordering** between the decision audit and permission-use consumption.
8. **Provider reconciliation** by idempotency-key lookup, never blind re-send.
9. **TLS/mTLS termination in the gateway**, plus IPv6 CIDR allow-listing.
10. **A remote signer interface** for HSM/KMS separation.
11. **External audit export** with HMAC and a persisted checkpoint.
12. **Retention** for derived records only.

Each item is covered in §11 and its evidence is mapped in §10.

---

## 2. Assets and threat model

| Asset | Where it lives | Primary threats |
|---|---|---|
| Agent bearer token / signing private key | Agent-side secret store | Theft, replay, cross-agent use |
| Administrator token | Operator secret store | Privilege escalation, brute force, credential stuffing |
| Issuer private key | Issuer process / HSM / key service | Forged permissions, unauthorized signing |
| Issuer public keys | Gateway database (seeded from env) | Trusting a withdrawn key, rotation breakage |
| Credential pepper | Gateway secret provider | Offline cracking of stolen credential hashes |
| Gmail downstream credential | Gateway secret provider | Direct bypass, leakage in logs/responses |
| Permission records | PostgreSQL | Tampering (detected by signature), stale use (expiry/max_uses) |

Out of scope for this phase: network-level attackers who already control the gateway host or database, malicious database administrators, and agents that hold their own downstream provider credentials. Those are covered by the limitations in §9.

---

## 3. Identity data model

Migration: `db/migrations/003_identity_security.sql`.

### 3.1 `agents`

| Column | Meaning |
|---|---|
| `agent_id` (PK) | Stable agent identity. |
| `org_id` | Tenant. Permission binding compares both IDs. |
| `active` / `disabled_at` | Kill switch for every credential of the agent. |
| `allowed_ips` | Optional exact-IP / IPv4-or-IPv6 CIDR allow-list. Empty means not configured. |

### 3.2 `agent_credentials`

| Column | Meaning |
|---|---|
| `credential_id` (PK, UUID) | Public identifier embedded in the token. |
| `agent_id` (FK) | Owner. One agent can have several independent credentials. |
| `key_hash` | HMAC-SHA-256 of the full token using the server-side pepper. Unique. |
| `scopes` | JSON array. Current agent scopes: `tools:send_email`, `tools:*`. |
| `signing_public_key` | Optional Ed25519 public key for signed requests (base64 SPKI DER or PEM). |
| `expires_at` | Optional expiry. Checked on every request. |
| `revoked_at` | Set once; checked on every request. |
| `last_used_at` | Best-effort operational metadata. |

### 3.3 `admin_credentials`

Same shape plus `admin_id`, `name`, administrator scopes, and `org_id`. `org_id = NULL` means a global administrator; a non-null `org_id` confines the credential to that tenant. There is no global admin key. A bootstrap credential can be seeded from `ADMIN_BOOTSTRAP_TOKEN`, optionally bound to an organization with `ADMIN_BOOTSTRAP_ORG_ID`.

Administrator scopes:

```
audit:read, audit:export, coverage:read,
permissions:read, permissions:write,
operations:read, operations:write,
issuer_keys:read, issuer_keys:write,
agents:read, agents:write,
supervision:read, supervision:write,
approvals:read, approvals:write,
admin_audit:read,
admin_credentials:read, admin_credentials:write,
*
```

`*` grants every scope. Granting `admin_credentials:write` is equivalent to full administrative control because the holder can mint new administrators.

### 3.4 `issuer_keys`

| Column | Meaning |
|---|---|
| `key_id` (PK) | The `kid` that signed permissions reference. |
| `public_key` | Ed25519 SPKI DER, base64. |
| `status` | `active`, `retired`, `revoked`. |
| `not_before` / `not_after` | Optional validity window. |
| `retired_at` / `revoked_at` | Lifecycle timestamps. |

### 3.5 `request_nonces`

`(credential_id, nonce)` primary key with an expiry timestamp. Nonces are consumed atomically with `INSERT ... ON CONFLICT DO NOTHING RETURNING`, so two concurrent replays cannot both succeed.

---

## 4. Agent authentication

### 4.1 Token format

```
aeg_<credential-uuid>_<256-bit-secret>
```

The secret is generated with `crypto.randomBytes(32)` and is shown to the caller once. Only `HMAC-SHA-256(pepper, token)` is stored. The token itself is never persisted by the gateway.

A parse-time credential ID allows an indexed lookup. A constant-time comparison of the peppered hash is still performed, so a valid-looking UUID alone does not authenticate.

### 4.2 Bearer path

`Authorization: Bearer <token>` is supported for compatibility. On every request the gateway checks:

1. token shape and credential lookup;
2. peppered-hash equality (constant time);
3. agent `active`;
4. credential `revoked_at`;
5. credential `expires_at`;
6. optional IP allow-list;
7. credential scope includes `tools:send_email`.

If `AGENT_AUTH_REQUIRE_SIGNED=true`, bearer requests are rejected with `SIGNED_AUTH_REQUIRED`. This is recommended for production because a bearer token is replayable by anyone who steals it.

### 4.3 Signed-request path

Headers:

```
Authorization: AEG-Signature <credential-uuid>
X-AEG-Timestamp: <unix seconds>
X-AEG-Nonce: <16-128 chars of [A-Za-z0-9._:-]>
X-AEG-Signature: <base64url Ed25519 signature>
X-AEG-Algorithm: ed25519        (optional; any other value is rejected)
```

Canonical signing string:

```
AEG-REQUEST-V1
<HTTP METHOD>
<request path>
<timestamp>
<nonce>
<sha256 hex of the exact request body bytes>
```

The signature is Ed25519 over the UTF-8 canonical string. Verification rejects:

- timestamp outside ±300 seconds;
- missing/malformed nonce;
- anything other than a 64-byte Ed25519 signature (86 base64url chars), which prevents algorithm-confusion input;
- an explicit non-Ed25519 algorithm header;
- a body whose hash does not match;
- a nonce already consumed by the same credential (`REPLAY_DETECTED`);
- credentials without a configured signing key (`SIGNED_AUTH_NOT_CONFIGURED`).

The nonce is only consumed after the signature and timestamp pass, so failed attempts do not burn a legitimate nonce.

### 4.4 Cross-agent binding

The agent identity is always derived from the credential row, never from request fields. After authentication, enforcement compares the permission's `agent_id` and `org_id` to the authenticated identity. A valid credential for agent B cannot use a permission issued to agent A (`PERMISSION_AGENT_MISMATCH`). Tested in `phase3.identity.test.ts` ("cross-agent credentials cannot use another agent permission").

### 4.5 Scope enforcement

Scopes are checked twice: at authentication and again in the enforcement service. A credential scoped only to another tool cannot reach `send_email` even if it authenticates. Tested through the credential-scope path; the existing `send_email`-only scope set is intentionally small.

### 4.6 TLS and mTLS

The gateway can terminate TLS itself (`src/server/httpServer.ts`):

- set `TLS_CERT_PATH` and `TLS_KEY_PATH` to serve HTTPS;
- set `TLS_CA_PATH` and `MTLS_REQUIRED=true` to require a client certificate signed by that CA; missing or untrusted client certificates are rejected during the handshake;
- alternatively set `TRUST_PROXY_TLS_TERMINATION=true` behind a trusted proxy and bind to loopback or a private address. Production rejects a public bind in that mode.

This was tested with generated certificates (a local CA, a server certificate and a client certificate) in `phase4.hardening.test.ts`. It has **not** been validated against the real proxy/CA used in a deployment. mTLS and request signing solve different problems: mTLS authenticates the channel/peer; request signing proves possession of the credential per request and prevents replay. Use both in high-assurance deployments.

---

## 5. Issuer key lifecycle and rotation

### 5.1 Statuses

| Status | New permissions | Verification of existing permissions |
|---|---|---|
| `active` | Allowed | Allowed while inside `not_before` / `not_after`. |
| `retired` | Allowed by the resolver (registration is an administrator action), but operators should switch signing to the new key. | Allowed until `not_after`. An existing `not_after` is preserved; if none exists, retirement sets a 31-day grace window. |
| `revoked` | Rejected | Rejected immediately, including permissions signed before revocation. |

The critical property: **retiring a key does not invalidate legitimate unexpired permissions**. The gateway resolves the key by `kid` on every use and only rejects if the key is revoked or outside its validity window.

### 5.2 Rotation runbook

1. Generate a new Ed25519 issuer keypair and choose a new `kid`.
2. Register the new public key:
   `POST /v1/admin/issuer-keys` with `{ "key_id", "public_key", "not_before?", "not_after?" }`.
3. Switch the issuer process to the new `ISSUER_KEY_ID` and private key.
4. Verify new permissions register and enforce.
5. Retire the old key:
   `POST /v1/admin/issuer-keys/:key_id/retire` with an optional `{ "not_after" }`.
6. Keep the old key `retired` at least until every permission it signed has expired. The default 31-day grace is deliberate: permission lifetimes are capped at 30 days. If the key already has a later `not_after`, retirement preserves it, so rotation never shortens a still-needed validity window.
7. If the old key is compromised, **revoke** it immediately instead of retiring it. This invalidates all permissions signed by that key, including active ones; re-issue the affected permissions with the new key.

### 5.3 Concurrent rotation

The registry is PostgreSQL-backed and uses atomic `UPDATE ... WHERE status <> 'revoked'` operations. A concurrent retire/register/resolve test asserts that in-flight resolution still succeeds during retirement and that concurrent registration is consistent (`concurrent key registration and rotation remains consistent`).

---

## 6. Administrator security

- No `ADMIN_KEY`. The gateway refuses to start if the obsolete variable is set.
- The only bootstrap path is `ADMIN_BOOTSTRAP_TOKEN`, which must use `adm_<uuid>_<secret>` and be at least 32 characters. It is seeded once; restarts do not overwrite lifecycle changes.
- Every administrator credential has explicit scopes, optional expiry and revocation.
- Endpoint authorization checks the required scope per route (`audit:read`, `permissions:write`, `issuer_keys:write`, etc.).
- A fixed-window per-credential request limit (`ADMIN_RATE_LIMIT_PER_MINUTE`) and a per-source/per-token authentication-failure limit (`ADMIN_AUTH_FAILURE_LIMIT_PER_MINUTE`) are enforced.
- Authentication failures are logged as structured `admin_auth_failed` events with IP, credential hint (first 12 characters only), and reason code. Successful authentication is not logged with the token.
- If no bootstrap token is configured and no administrator credential exists, the admin surface returns 404.
- Administrator mutations append ATTEMPT and outcome events to a separate per-organization (or `global`) hash chain (`admin_audit_events`). `GET /v1/admin/admin-audit?org_id=…` lists it and `GET /v1/admin/admin-audit/verify?org_id=…` verifies it. Modifying an event is detected as `EVENT_HASH_MISMATCH`.
- A tenant-scoped administrator (`org_id` non-null) is confined to its organization on audit, permission, operation, agent and credential routes. Cross-tenant reads return 403 `FORBIDDEN`; global-only routes return 403 `GLOBAL_ADMIN_REQUIRED`.
- Production forces the database-backed shared rate limiter. Development and the default test profile still use the in-process limiter.

Administrator actions are now hash-chained (§11.3). The rate limiter is shared across replicas in production; see §11.5.

---

## 7. Secrets management

`src/security/secrets.ts` defines a `SecretsProvider` interface with three implementations:

| Provider | Use |
|---|---|
| `env` (default) | Development and simple deployments. Reads process environment / `.env`. |
| `file` | Mounted secret volumes (Docker/Kubernetes/ECS). One file per secret. |
| `http` | A secrets-manager sidecar or broker. The bootstrap bearer token comes from env/file and is never placed in a URL. |

Startup loads `GMAIL_MOCK_TOKEN` (≥16 chars), `CREDENTIAL_PEPPER` (≥32 chars) and, when configured, `AUDIT_EXPORT_SECRET` through the provider. `ADMIN_BOOTSTRAP_TOKEN`, issuer secrets, the issuer private key and the optional previous pepper are optional and validated when present.

The `http` provider was exercised against a local broker in `phase4.hardening.test.ts`: it authenticates with a bootstrap bearer token, fetches each required secret by name and does not print the value. **Production refuses `SECRETS_PROVIDER=env`.** Plain HTTP is accepted only for loopback or private addresses; a bearer-carrying broker or signer URL on a public host must use HTTPS. No vendor-specific adapter (Vault, AWS Secrets Manager, etc.) is bundled or integration-tested here.

Rules enforced by the implementation:

- missing or too-short required secrets abort startup;
- error messages name the variable but never include the value;
- credential listings expose metadata only, never `key_hash` or tokens;
- `tokenPrefixHint()` is the only token material allowed near logs;
- the gateway does not store plaintext agent or admin tokens;
- `.env`, `config/agents.json`, `config/public-keys.json` and `.data/` are git-ignored.

A production secrets manager is supported through the `http` provider, but no specific vendor (Vault, AWS Secrets Manager, etc.) is bundled or integration-tested in this environment. The provider contract is intentionally small to keep that integration straightforward.

Issuer private keys are never loaded by the gateway. The optional issuer service (`src/issuerServer.ts`) loads its private key through the same secrets layer and refuses group/world-readable key files on POSIX.

---

## 8. Migration from Phase 2

### 8.1 Remove the static admin key

1. Remove `ADMIN_KEY` from the environment and `.env`. The gateway now refuses to start if it is set.
2. Generate a bootstrap administrator token in the required format:

   ```powershell
   node -e "const {randomUUID,randomBytes}=require('crypto');process.stdout.write('adm_'+randomUUID()+'_'+randomBytes(32).toString('base64url'))"
   ```

3. Put it in `ADMIN_BOOTSTRAP_TOKEN` via the secrets provider, set `ADMIN_BOOTSTRAP_SCOPES` (default `*`), and start the gateway once to seed it.
4. Issue named, scoped administrator credentials through `POST /v1/admin/admin-credentials`, store their tokens in the secret manager, and then remove the bootstrap token. Existing administrator credentials remain usable without it.

### 8.2 Replace static agent keys

Phase 2 `config/agents.json` entries with `api_key_sha256` are rejected with an explicit migration error. They cannot silently remain non-expiring and unscoped.

1. Generate `CREDENTIAL_PEPPER` (≥32 random chars) and store it in the secret manager.
2. Create each agent through `POST /v1/admin/agents`.
3. Issue a credential through `POST /v1/admin/agents/:agent_id/credentials` with explicit scopes and, where possible, `expires_in_seconds`.
4. Deliver the returned token to the agent once, through a secure channel. Do not paste it into tickets, logs or source control.
5. For signed requests, issue a credential with `generate_signing_key: true`, store the returned private key in the agent's secret store, and set `AGENT_AUTH_REQUIRE_SIGNED=true` after all agents migrate.
6. Delete the old static key from the registry and rotate any downstream credentials that may have been exposed.

A development-only bootstrap is available:

```powershell
Copy-Item .env.example .env
npm.cmd run identity:init
```

`identity:init` writes local secrets to `.env` and a scoped development credential to `config/agents.json`. Both are git-ignored. It prints the development agent token once (and stores it as `DEV_AGENT_TOKEN` in `.env` for local convenience). Never use this path in production.

### 8.3 Migrate issuer trust to the key registry

- Existing `PERMISSION_PUBLIC_KEYS(_PATH)` values are seeded into `issuer_keys` as `active` on startup if the `kid` does not already exist. Existing lifecycle changes are not overwritten.
- If the database already contains a key with a different public key under the same `kid`, startup/registration fails rather than silently trusting the wrong material.
- Thereafter, rotate keys through the admin API (§5.2) rather than editing the environment map.

### 8.4 Database migration

Migrations are now versioned and checksummed (`src/db/database.ts`):

- `db/migrations/*.sql` are applied in lexical order;
- each applied file is recorded in `schema_migrations` with a SHA-256 checksum;
- each migration and its checksum row run in one transaction;
- editing an applied migration aborts startup with a checksum-drift error instead of silently diverging.

`db/migrations/004_production_hardening.sql` adds `admin_credentials.org_id`, `rate_limit_buckets`, `admin_audit_chain_head`, `admin_audit_events`, `audit_export_state`, and `operations.last_reconciled_at`. Back up the database before first applying it in a real environment. The PostgreSQL adapter, migration runner and forced RLS are exercised on PGlite here and on server PostgreSQL in CI (`evidence/infra-pg-ci.txt`, versions in `evidence/infra-pg-setup-ci.txt`); a customer's own cluster remains an external validation.

---

## 9. Remaining limitations

These are genuine gaps, not planned features disguised as done. `REMEDIATION_PLAN.md`
assigns each one a status classification and evidence pointer.

1. **Revocation is checked at request authorization time and re-checked immediately before the side effect.** A request already dispatched to the provider when revocation lands is not cancelled.
2. **Bearer mode remains replayable and is still a development default.** Production forces signed requests, but non-production deployments can still opt into bearer.
3. **No concrete secrets-manager vendor is integration-tested.** The `http` provider contract is tested against a local broker by `scripts/validate-infra.ts secrets`, including revocation failing closed; a vendor's rotation behaviour is not.
4. **Issuer private key protection is deployment-dependent.** The remote-signer interface exists, and `validate-infra.ts signer` proves the issuer process holds no key, but no real HSM/KMS is integrated or tested here (the PKCS#11 backend is unvalidated). A stolen software key can mint arbitrary permissions until revoked.
5. **TLS/mTLS was tested with generated certificates**, not the real proxy/CA in a deployment. `validate-infra.ts mtls` proves a trusted client certificate is accepted and both no-certificate and other-CA clients are rejected; the proxy path is exercised only when `PROXY_URL` is set.
6. **The rate limiter and migration runner were exercised on PGlite.** `scripts/validate-infra.ts pg` plus the `postgres-rls` CI job run the same migrations and RLS assertions against a server PostgreSQL container whose major matches the runner's `pg_dump` (`evidence/infra-pg-setup-ci.txt`); the CI run is not executed in this local environment.
7. **Provider reconciliation depends on the provider honoring the idempotency key and exposing lookup.** Only the Gmail mock is tested.
8. **Cross-store atomicity is not a distributed transaction.** The decision audit and permission-use consumption are ordered, but a crash between them can require operator review.
9. **RLS is validated on server PostgreSQL in CI, not on a customer's cluster.** The policies are permissive when no tenant is pinned, superusers bypass them, and production must run the application as a non-superuser role. `validate-infra.ts pg` asserts `is_superuser=off`, `rolbypassrls=false`, forced RLS on all seven tenant tables and cross-tenant `UPDATE`/`DELETE` affecting zero rows (`evidence/infra-pg-ci.txt`); the customer's ownership, connection-pool and replica model still needs its own run.
10. **Hash chaining is tamper-evident, not tamper-proof.** External export detects a rewritten local chain only if the customer stores the checkpoint outside the operator's control.
11. **Export replay rejection still depends on the receiver.** The gateway supplies `generated_at`, a nonce, a freshness helper and a bounded in-process `ExportReplayGuard`; a multi-replica receiver must still back nonce storage with a shared store.
12. **Egress control is a template, not a deployed control.** An agent with its own downstream credential can send directly, and the coverage report says `UNPROTECTED`. `infra/egress/` holds a default-drop nftables policy for the agent host (loopback, DHCP, DNS/NTP to a named resolver, and the gateway address only) plus a dry-run/apply script; CI proves the rendered ruleset parses, but no real network was filtered here. IP allow-listing is coarse for CDN-fronted providers, DNS remains an exfiltration path, and root on the agent host can remove the rules.
13. **Only `send_email` is registered.** Other MCP tools, LangGraph and arbitrary HTTP tools are not intercepted.
14. **MCP is JSON-RPC over HTTP plus a stdio relay bridge.** The bridge adds no local policy and fails closed; there is no Streamable HTTP/SSE transport, resources/prompts surface or full conformance suite.
15. **The benchmark covers only the CPU-bound path.** `npm run benchmark` measures Cedar evaluation, audit hashing, decision signing and permission verification; it does not measure PGlite, sockets, the provider or server PostgreSQL.
16. **No end-user login or self-service dashboard.** A Phase 9 admin-credential operator console (`/console`) covers supervised tasks and approvals only. Cedar policy is startup-loaded and has no authoring UI or hot reload.
17. **The bootstrap administrator can self-provision unlimited credentials** until the token is removed; production only limits its lifetime to ≤1 hour. `npm run bootstrap:remove` revokes it, but an operator must run it and clear the token.
18. **IP allow-listing is optional.** Empty lists mean no restriction.
19. **The optional issuer service listens on plain HTTP.** Bind it to loopback/private behind TLS termination, or extend it with the gateway's TLS listener. Its outbound HSM/KMS leg does enforce HTTPS-or-private.
20. **Forwarded TLS and client-IP handling are trust assertions.** `TRUSTED_PROXY_CIDRS` limits who may assert them and the chain parser is unit-tested, but the gateway cannot prove the proxy itself terminates TLS or appends `X-Forwarded-For` correctly.
21. **The agent auth-failure limiter locks out the whole source address.** Behind NAT this can briefly deny legitimate peers; the trade-off stops unbounded audit writes.
22. **Attacker-driven replay attempts are not separately rate limited.** Replays are audited, but an actor who already holds a valid credential can force many replay events.

---

## 10. Test evidence

Run:

```powershell
npm.cmd run typecheck
npm.cmd test
```

Required security cases and where they are asserted:

| Required case | Test | Assertion |
|---|---|---|
| Revoked key rejected | `phase3.identity.test.ts` → "revoked issuer keys reject permissions that were signed before revocation" | HTTP 403 `ISSUER_KEY_REVOKED` after admin revocation. |
| Expired key rejected | `phase3.identity.test.ts` → "expired issuer keys reject permissions at use time" and "issuer key expiry and revocation are enforced by the store clock" | HTTP 403 `ISSUER_KEY_EXPIRED`; store returns the same code with a past `not_after`. |
| Key rotation | `phase3.identity.test.ts` → "issuer key rotation retains permissions signed by a retired key" | Old permission still executes after retirement; retirement preserves an existing `not_after`; a new key signs and executes a new permission. |
| Invalid signature rejected | `phase3.identity.test.ts` → "signed requests reject invalid signatures and stale timestamps" | 401 `REQUEST_SIGNATURE_INVALID` for a tampered Ed25519 signature; 401 `REQUEST_TIMESTAMP_INVALID` for a stale timestamp. |
| Replay rejected | `phase3.identity.test.ts` → "signed requests are single-use and replay is rejected by nonce" | First signed request 200; identical replay 401 `REPLAY_DETECTED`. |
| Cross-agent credential rejected | `phase3.identity.test.ts` → "cross-agent credentials cannot use another agent permission..." | Agent B's valid token gets 403 `PERMISSION_AGENT_MISMATCH` on Agent A's permission. |
| Unauthorized admin rejected | `phase3.identity.test.ts` → "administrator credentials are scoped..." and "repeated administrator authentication failures are rate limited" | Anonymous/agent token 401; missing scope 403; repeated failures 429. |
| Credential leakage | `phase3.identity.test.ts` → "credential material is never returned by listings, audit events, or logs" | Listings, audit JSON and gateway logs contain no token, pepper, Gmail credential or `key_hash`. |
| Concurrent key rotation | `phase3.identity.test.ts` → "concurrent key registration and rotation remains consistent" | Concurrent retire/register/resolve all succeed; grace deadline set; concurrent registrations consistent. |
| Expired agent credential | `phase3.identity.test.ts` → "expired agent credentials are rejected" | 401 `AGENT_CREDENTIAL_EXPIRED`. |
| Revoked agent credential | `phase3.identity.test.ts` → "cross-agent credentials..." | 401 `AGENT_CREDENTIAL_REVOKED` immediately after revocation. |

Phase 4 cases (`test/phase4.hardening.test.ts`):

| Required case | Assertion |
|---|---|
| Production profile | A complete production env loads; each missing/disabled control is rejected at startup. |
| HTTP secrets contract | Required secrets load through bearer-authenticated HTTP without value leakage. |
| Cleartext transport rejected | A remote signer or secrets broker on a public host must use HTTPS; loopback/private HTTP is allowed. |
| Pepper rotation | Old-pepper credentials verify, rehash and then fail with the old pepper (agent and admin). |
| Shared rate limiter | Two instances share a window; excess is denied; a new window resets. |
| Admin audit | Modification is detected at the correct sequence. |
| Retention | Derived records are purged; audit history survives. |
| IPv6 | Exact and CIDR ranges behave correctly. |
| Migration drift | An edited applied migration aborts startup. |
| Remote signer | A remote HTTP signer (file-backed Ed25519) produces a verifiable signature with no local key; tampered payload and wrong token are rejected. |
| External export | HMAC verification, wrong-secret rejection, idempotent checkpoint. |
| TLS/mTLS | Trusted client accepted; missing client rejected. |
| Tenant admin | Own-org allowed; cross-org and global-only denied; mutation denied. |
| Default expiry | A credential issued without a TTL has `expires_at`. |
| Reconciliation | Ambiguous provider result reconciles without a second send. |

Phase 5 cases (`test/phase5.hardening.test.ts`):

| Required case | Assertion |
|---|---|
| Proxy trust | `X-Forwarded-Proto: https` is honoured only from `127.0.0.1/32` and `10.0.0.0/8`; a public peer is not secure even with the header; a TLS listener is secure regardless. `clientIp` returns the rightmost non-proxy `X-Forwarded-For` entry and ignores spoofed left entries and untrusted peers. |
| Production proxy validation | Proxy termination without `TRUSTED_PROXY_CIDRS` and an invalid CIDR are rejected; a valid plan loads. |
| Redirect refusal | Gmail send/lookup and the secret broker receive a 302; the redirect target gets zero requests; the provider result is `UNKNOWN`/failure, not a leaked credential. |
| Export replay | The batch has `generated_at` and a unique nonce; signature verifies; freshness rejects a stale batch; successive batches have different nonces. |
| RLS | A non-superuser role pinned to org A sees only org A; an org B insert is rejected by the policy; `withTenant()` pins context without error. |
| Auth-failure limiting | Two bad tokens → 401; the third request → 429 `AUTH_RATE_LIMITED`. |
| Replay audit | A second identical `Idempotency-Key` call returns `idempotent_replay` and an `IDEMPOTENT_REPLAY` event matching `replay_event_id`. |
| Bootstrap revocation | The revoked bootstrap credential authenticates before revocation and returns `ADMIN_CREDENTIAL_REVOKED` after. |
| Mid-request revocation | `isCredentialActive` flips to false after revocation, which the enforcement service uses to fail closed. |

The full suite result is recorded in `DEVELOPMENT_STATUS.md`. Do not update the
claimed test counts without a fresh `npm.cmd test` result.

Phase 7 cases (`test/phase7.mcpStdio.test.ts`):

| Required case | Assertion |
|---|---|
| Forwarding | A `tools/call` frame is relayed to `POST /v1/mcp` with the host token and the returned decision. |
| Defaults | `AEG_DEFAULT_TASK_ID`/`AEG_DEFAULT_PERMISSION_ID` are injected when the model omits them. |
| Deterministic retries | The derived `Idempotency-Key` makes a retried call replay instead of re-sending. |
| Fail-closed transport | An unreachable gateway or timeout yields an `isError` result with a `BLOCK` decision. |
| Fail-closed response | A non-JSON or mismatched-id response yields `BLOCK`, never a silent allow. |
| Notifications | JSON-RPC notifications are handled without a response frame. |
| Local input rejection | Malformed frames are rejected before they reach the gateway. |
| Host config merge | Generated Claude/Cursor/OpenCode config preserves unrelated settings. |
| End-to-end | A real stdio process returns `ALLOW` for a granted permission and `TASK_DRAFT_ONLY`/`BLOCK` for a draft-only permission. |

Phase 8 cases (`test/phase8.supervision.test.ts`):

| Required case | Assertion |
|---|---|
| Task and activity | A supervised task stores the objective and lists its `EXECUTED` operation. |
| Tool-call limit | `max_tool_calls` blocks the next call with `TASK_TOOL_CALL_LIMIT` and no extra provider send. |
| Repetition | The configured threshold blocks the next identical call with `REPETITION_LIMIT`. |
| Approval request | A task with `approval_actions` returns `202 REQUIRE_APPROVAL`, does not execute and exposes the pending summary. |
| Approval resume | After approval, a retry with a fresh `Idempotency-Key` executes once and consumes the approval. |
| Approval audit | The enforcement chain records `REQUIRE_APPROVAL` with the matching `approval_id`. |
| Rejection | A rejected request blocks identical retries with `APPROVAL_REJECTED`. |
| Completed task | A completed task refuses further calls with `TASK_NOT_ACTIVE`. |
| Fail-closed default | With `REQUIRE_SUPERVISED_TASK=true`, an unsupervised task returns `TASK_NOT_SUPERVISED`. |

Phase 9 cases (`test/phase9.operations.test.ts`, `test/phase9.console.test.ts`):

| Required case | Assertion |
|---|---|
| Expiry transition | `expireStale` moves pending and approved rows past expiry to `expired` and leaves live rows pending. |
| Read-time accuracy | `list`/`get`/`decide` never present an expired request as pending; an expired request cannot be approved and a retry creates a new request. |
| Retention | `runRetention` expires stale approvals, purges decided ones after the window, keeps live pending ones, and leaves `audit_events` unchanged. |
| Console policy | `/console` returns HTML with a nonce-bound CSP, `connect-src 'self'`, `frame-ancestors 'none'`, `no-store` and no inline-script exception. |
| No credential in page | The console HTML contains no admin token, agent token or pepper, and calls the authenticated admin routes. |
| Method safety | Non-GET `/console` returns 405 with `Allow: GET`. |
| Version markers | `healthz` reports phase 10 and MCP `initialize` reports `0.10.0`. |

Phase 10 cases (`test/phase10.cedar.test.ts`, `test/phase11.signedDecisions.test.ts`, `test/phase12.retry.test.ts`, `test/phase13.telemetry.test.ts`, `test/phase14.adversarial.test.ts`):

| Required case | Assertion |
|---|---|
| Real Cedar engine | `cedar-wasm` 4.x is loaded; the active policy contains a permit and a Cedar action; `send_allowed` is `CEDAR_ALLOW`. |
| Deny by default | `draft_only` and unknown permission values are denied; an empty policy set denies even `send_allowed`; invalid policy/schema is rejected at startup. |
| Policy versioning | The version is content-addressed and identical only for identical policy+schema; every decision audit event carries `policy_id`/`policy_version`; `/v1/admin/policy` requires `policy:read`. |
| Decision signature | A signed body verifies; any field change, missing signature, wrong key or unexpected key id fails; the gateway publishes its key; the SDK accepts a genuine ALLOW and fails closed on a wrong key or stripped signature. |
| Retry contract | Every execution status maps to an explicit non-retryable directive; an ambiguous send requires reconciliation and an idempotent retry does not send twice; the SDK normalizes an ambiguous ALLOW to a fail-closed reconcile-required result. |
| Trace context | A valid `traceparent` is continued with a new span id and echoed; invalid input is replaced; the audit detail records the same `trace_id`. |
| Metrics | Anonymous access is 401, `metrics:read` is required, JSON counters advance by decision reason, and Prometheus text exposes the same values. |
| Adversarial input | Hostile bodies (malformed, duplicate keys, prototype shapes, control characters, deep nesting, random bytes, oversized) never return 5xx or leak a stack trace; path/method/MCP bypass attempts do not execute; cross-agent/org/revoked/expired permissions, idempotency-key reuse and Cedar lookalike values are denied. |

---

## 11. Phase 4 controls

### 11.1 Production profile

`APP_ENV=production` refuses to start unless all of the following hold. Each is
asserted in the production-profile test.

| Control | Requirement |
|---|---|
| Signed agent auth | `AGENT_AUTH_REQUIRE_SIGNED=true`; explicit `false` is rejected |
| Credential expiry | `REQUIRE_CREDENTIAL_EXPIRY=true`; explicit `false` is rejected |
| Database | `DATABASE_URL` set (no embedded PGlite) |
| Secrets | `SECRETS_PROVIDER` is `file` or `http`, never `env` |
| Transport | TLS cert/key configured, or `TRUST_PROXY_TLS_TERMINATION=true` with `TRUSTED_PROXY_CIDRS` and a loopback/private bind |
| Rate limiting | `RATE_LIMIT_BACKEND=database` |
| Agent auth failures | `AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` is positive (0 disables the limit outside production) |
| Downstream transport | `GMAIL_MOCK_URL` is HTTPS unless the host is loopback/private |
| Bootstrap | `ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS <= 3600` when set; the default is 3600 |
| Legacy key | `ADMIN_KEY` absent |
| Decision signing | `DECISION_SIGNING_KEY_PATH` or `DECISION_SIGNING_KEY_PEM` set (not both), so SDKs can verify decisions |
| Credential TTL | `DEFAULT_CREDENTIAL_TTL_SECONDS` positive and ≤365 days |

These are configuration guards. They do not prove the external database, proxy or
secrets manager is correctly operated.

### 11.2 Tenant-scoped administrators

`admin_credentials.org_id` is resolved from the credential on authentication. A
scoped administrator is restricted to its organization on audit, permission,
operation, agent and credential routes. Cross-org requests return 403 `FORBIDDEN`;
global-only routes (for example issuer-key management) return 403
`GLOBAL_ADMIN_REQUIRED`.

### 11.3 Administrator audit chain

`admin_audit_events` and `admin_audit_chain_head` mirror the enforcement chain but
are keyed by an explicit `chain_id` (the organization id or `global`). Appends are
serialized per chain, and mutation routes record an `ATTEMPT` event and an outcome
event. `GET /v1/admin/admin-audit` lists events; `/verify` recomputes the chain and
returns the first bad sequence and a reason (`EVENT_HASH_MISMATCH`,
`CHAIN_LINK_MISMATCH`).

### 11.4 Dual-pepper rotation

`CREDENTIAL_PEPPER` is the current pepper; `CREDENTIAL_PEPPER_PREVIOUS` is the
retiring pepper. Authentication first tries the current pepper, then the previous
one. On success with the previous pepper the stored hash is rehashed to the current
pepper. Operators remove `CREDENTIAL_PEPPER_PREVIOUS` only after every active
credential has rehashed (check `last_used_at`) or the longest credential lifetime
has elapsed.

### 11.5 Shared rate limiter

`RATE_LIMIT_BACKEND=database` selects `DatabaseRateLimiter`, which performs one
atomic `INSERT ... ON CONFLICT DO UPDATE` per request against `rate_limit_buckets`.
Every replica therefore shares one window. `memory` remains for development and
single-process tests. Expired buckets are purged by retention.

### 11.6 Provider reconciliation

The gateway sends `x-aeg-idempotency-key` (the operation id) on every downstream
call. `POST /v1/admin/operations/:id/reconcile` asks the provider whether that key
already produced a message and records the result. It never re-sends. The Gmail
mock implements this contract and a test drives an `accept_then_error` response to
prove one stored message after reconciliation.

### 11.7 External audit export

`POST /v1/admin/audit/export` reads events after a persisted per-organization
checkpoint, sends an HMAC-SHA-256 signed batch to `AUDIT_EXPORT_URL`, and advances
the checkpoint only on success. Re-running with no new events is idempotent. The
receiver is customer-controlled; the gateway cannot prove the customer stores the
checkpoint outside its own control.

### 11.8 Retention

`src/maintenance/retention.ts` purges expired nonces, expired rate-limit buckets
and old `EXECUTED`/`FAILED` operations. `PENDING`/`UNKNOWN` operations are kept
for reconciliation. It never deletes `audit_events` or `admin_audit_events`.
`RETENTION_INTERVAL_SECONDS` schedules it; `0` disables the in-process scheduler.

---

## 12. Phase 5 controls

Phase 5 closes the remaining code-side gaps found while reviewing the Phase 4
claim set. Every control below is implemented and has a passing test in
`test/phase5.hardening.test.ts`; external-infrastructure dependencies are called
out explicitly.

### 12.1 Outbound redirect refusal

All outbound calls that carry a bearer credential (`GmailClient` send/lookup,
`HttpSecretsProvider`, `HttpPermissionSigner`, audit export) set
`redirect: 'error'`. A 3xx response is an error even when the redirect target is
a private address. This removes the class of attack where a compromised or
spoofed endpoint redirects the gateway's credential to an attacker-controlled
host. Limits: DNS/IP-level attacks and a genuinely malicious endpoint that
receives the credential directly are out of scope.

### 12.2 HSTS and trusted proxy termination

`applySecurityHeaders` emits `Strict-Transport-Security: max-age=31536000`
(without `includeSubDomains`, because that is only safe when every subdomain is
HTTPS) only when `isSecureRequest()` is true. That function returns
true when the gateway itself terminated TLS, or when
`TRUST_PROXY_TLS_TERMINATION=true` and the peer is inside `TRUSTED_PROXY_CIDRS`
and sent `X-Forwarded-Proto: https`. Production refuses to start with proxy
termination enabled and an empty proxy list. Requests that arrive directly on the
plaintext listener from an untrusted peer are answered `403 UNTRUSTED_PROXY`
before authentication. Behind a trusted proxy, `clientIp()` walks
`X-Forwarded-For` from the right and skips configured proxy addresses, so IP
pinning and per-source rate limits see the client, not the proxy; entries further
left are treated as attacker-controlled. Limits: the proxy's own TLS correctness
is not provable by the gateway.

### 12.3 Authenticated-export freshness

Exported batches include `generated_at` and a random `nonce`, mirrored in
`x-aeg-timestamp` and `x-aeg-nonce`. `auditExportIsFresh(payload, maxAgeSeconds)`
rejects a batch older than the window (and future-dated beyond 60 seconds).
`ExportReplayGuard` stores accepted nonces for the window and rejects a duplicate
as `REPLAYED`, returning `STALE` for an old batch and `CAPACITY` when its bound is
reached. The HMAC covers the timestamp and nonce because they are part of the
signed payload. A multi-replica receiver must back the same check with a shared
store; the in-process guard is a reference implementation, not a distributed one.

### 12.4 Idempotent replay audit

When an `Idempotency-Key` matches an existing operation, the gateway still does
not re-execute or contact the provider, but it appends an `IDEMPOTENT_REPLAY`
event to the organization's enforcement chain. The response carries
`replay_event_id` and the stored operation id/status. This makes repeated access
to a privileged result visible without inflating the send count.

### 12.5 Agent authentication-failure rate limiting

`AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` (default 60) is checked against the source
address before authentication. Failures increment the shared limiter key; once
the limit is reached, requests return `429 AUTH_RATE_LIMITED` with
`Retry-After: 60`. This bounds audit writes caused by credential guessing. The
limiter is the same `RateLimiter` implementation as admin rate limiting, so the
database backend shares the window across replicas. Trade-off: a shared NAT
address can be temporarily locked out.

### 12.6 Final revocation check

`EnforcementService` accepts an `isCredentialActive` hook. Immediately before the
downstream side effect (after the decision audit and permission-use ordering), it
re-reads the credential and agent state. If the credential expired or was
revoked, or the agent was disabled, the request fails with
`CREDENTIAL_REVOKED_DURING_REQUEST`, writes an execution-failure event and
records the operation as `FAILED`. This narrows the authentication-to-execution
window; it cannot cancel a provider call that has already left the process.

### 12.7 Bootstrap removal

`npm run bootstrap:remove` (with `GATEWAY_URL` and a durable `ADMIN_TOKEN` that
has `admin_credentials:write`) lists administrator credentials, revokes every
active credential whose `admin_id` is `bootstrap`, and exits non-zero if none
were found. It prints the follow-up step: remove `ADMIN_BOOTSTRAP_TOKEN` and
restart. The underlying revocation path is covered by the bootstrap-revocation
test; the staged operational run is an external prerequisite.

### 12.8 PostgreSQL row-level security

Migration `005_tenant_rls.sql` enables and forces policies on
`permission_records`, `operations`, `audit_events`, `audit_chain_head` and
`agents`. Each policy allows a row when `current_setting('aeg.tenant_id', true)`
is unset/empty or equals `org_id`, for both `USING` and `WITH CHECK`.
`withTenant(db, orgId, fn)` opens a transaction, calls
`SELECT set_config('aeg.tenant_id', $1, true)` and runs the work inside it, so a
pooled connection cannot leak tenant context. `setTenantContext` is also used by
the audit append, permission consume, operation and tenant-scoped admin/audit
read paths.

The policies intentionally stay permissive when no tenant is pinned so
migrations, global administrators and maintenance jobs still work. RLS is a
defense-in-depth boundary, not a replacement for the application checks.
Validation status: tested on PGlite by creating a non-superuser role and proving
that cross-org reads are filtered and cross-org inserts are rejected. PGlite's
default `postgres` role is a superuser and bypasses RLS, so the helper itself is
only exercised for context-setting in that environment. Real PostgreSQL role,
ownership, `FORCE RLS` and pool behavior remain to be validated.

---

## 13. Target architecture constraints (requested; status noted per item)

These are design constraints for the requested universal enforcement platform. They
exist so future work does not create a second policy path or claim enforcement it
cannot provide. Nothing in this section is implemented beyond the controls
cross-referenced in §11–§12. Status by workstream is in `DEVELOPMENT_STATUS.md` §10
and `REMEDIATION_PLAN.md` §6.

### 13.1 One decision point

- Every adapter (HTTP middleware or proxy, MCP, LangGraph node, SDK client) must
  produce the same authorization request and call the same enforcement service.
  Adapters must not evaluate policy themselves.
- A tool is protected only when it is registered with an action, resource and
  input schema. Unknown or unregistered tools must fail closed.
- The coverage report must keep labelling independent-credential paths
  `UNPROTECTED`; an adapter existing in the repository is not evidence that a
  deployment routes traffic through it.

### 13.2 Cedar, deny-by-default

**Implemented in Phase 10 for `send_email`.** The engine is the official
`@cedar-policy/cedar-wasm` package (`4.15.0`); no custom policy syntax is
presented as Cedar.

- The policy and schema are files loaded once at startup, parsed, validated in
  `strict` mode and preparsed. The schema distinguishes agent principals, the
  `send_email` action, the email resource and a context object carrying tenant,
  agent, task, permission and action.
- Authorization is deny-by-default: an explicit permit is required. Invalid
  policies, schema violations and engine errors deny.
- The policy version is content-addressed and recorded with `policy_id` in every
  decision event. `GET /v1/admin/policy` exposes it to `policy:read`; simulation
  evaluates a case set through the same engine.
- Tests assert no matching permit denies and lookalike/injected permission values
  are denied. A policy authoring UI, hot reload, per-tool policies beyond
  `send_email` and a distributed policy store remain NOT IMPLEMENTED.

### 13.3 Identity separation

- Separate the agent (what is calling), the user (on whose behalf), the tenant
  (isolation boundary), the workload (where it runs) and any delegation chain.
- Every decision context carries every applicable identity. Delegation must be
  explicit (`act` / `may_act`), verifiable and time-bounded; an agent must never
  implicitly inherit a user's authority.
- Tenant identity is derived from the authenticated credential or workload and is
  bound into every query. A tenant value supplied only by the client is never
  trusted.

### 13.4 Credential security

- Keep the current properties: peppered hashes, scopes, IP pinning, expiry,
  revocation, dual-pepper rotation, separate admin and agent credentials, and the
  final pre-execution re-check.
- Add short-lived workload credentials and an exchange/rotation path without
  downtime. Secret values are never returned by any API or log.
- HSM/KMS support may use the existing signer interface, but a real integration
  must keep the key non-exportable and be tested before any claim is made.

### 13.5 Execution safety

- A downstream call always has a timeout. An `Idempotency-Key` is mandatory for
  side effects, and one key produces at most one effect.
- Ambiguous outcomes are reconciled by provider lookup; the gateway never
  blind-retries an ambiguous send. Phase 10 makes this explicit: every response
  carries `retry { allowed: false, reconcile_required, reason }`, and the SDK
  normalizes an ambiguous ALLOW to a fail-closed, reconcile-required result.
- Approval gates are a distinct decision state (`REQUIRE_APPROVAL`) with an
  authenticated approver, an expiry and a record in the decision event. Phase 8
  implements this for `send_email`: a supervised task can require approval, the
  request is durable and tenant-scoped, matching is by
  `(org, agent, task, permission, tool, request_hash)` rather than the idempotency
  key, and the approval is consumed atomically before the send. There is no
  end-user login; the admin credential is the approver, and Phase 9 adds an
  admin-credential operator console and CLI (§13.14).
- Bypass control must be network-level (egress policy, proxy or provider
  allow-listing). An agent that holds its own provider credential can bypass any
  in-process check, and the coverage report must say so.
- Execution stays fail-closed when audit or policy storage is unavailable.

### 13.6 Audit integrity

- Decision events are written before the effect; execution events after it.
  Events are append-only and hash-chained per org, with a separate admin chain.
- External export is signed and checkpointed. Batches carry a timestamp and
  nonce; receivers enforce freshness and store seen nonces (the in-process
  `ExportReplayGuard` is a reference, not a distributed store).
- "Tamper-proof" must not be claimed until events are stored in WORM or
  customer-controlled storage outside the gateway operator's database.

### 13.7 Production operations

- Run PostgreSQL as a non-superuser application role and validate `FORCE RLS`,
  ownership and pooled-connection behavior.
- Migrations are checksummed, one-way and transactional; an edited applied
  migration aborts startup.
- Add metrics and tracing for decision latency, denials, replay, authentication
  failures and downstream errors, with tenant-safe labels. Phase 10 adds bounded
  request/decision counters and latency aggregates at authenticated
  `GET /v1/admin/metrics` (+ Prometheus text) and W3C `traceparent` continuation
  with `trace_id` in audit details. External collectors, backup/PITR and a
  rehearsed restore with documented RPO/RTO are still NOT IMPLEMENTED.

### 13.8 Security testing

- Keep the current failure-injection and cross-tenant tests, then add a bypass
  matrix (direct provider access, MCP alias, HTTP request smuggling, header
  spoofing, replay, cross-tenant id substitution), parser fuzzing, and Cedar
  policy regression tests. Phase 14 adds a dedicated adversarial/bypass suite
  covering hostile-body parsing, path/method/MCP bypass, cross-agent/org/
  revoked/expired permissions, idempotency reuse and Cedar lookalike values;
  direct-provider egress remains an infrastructure control. Continuous
  coverage-guided fuzzing and external penetration testing are NOT IMPLEMENTED.
- Phase 6 adds the SDK conformance cases: an unregistered tool and an
  unreachable gateway both fail closed, an inconsistent ALLOW is downgraded to
  BLOCK, and HTTP/MCP return the same decision for the same manifest entry.

### 13.9 Integration SDK

- The SDK registers a tool by declaring its action, resource and input schema,
  authenticates to the gateway, and verifies the returned decision.
- It must not contain a local "allow" fallback. If the gateway is unreachable the
  call fails closed; any explicitly configured development bypass must be
  impossible to enable in production and must be reported by coverage.
- Phase 6 implements the reference client in `src/sdk/client.ts`. It refuses
  plaintext non-loopback URLs, refuses redirects, applies a timeout, and turns
  network errors, non-JSON responses and inconsistent decisions into BLOCK.
  Phase 10 adds optional Ed25519 decision verification: when a public key is
  configured, a missing, invalid or unexpected-key signature becomes a
  fail-closed `DECISION_SIGNATURE_INVALID` BLOCK. The SDK is still a source
  reference, not a published registry package, and has no cross-language
  conformance suite.

### 13.10 Deployment models

- **SaaS:** requires a control plane, per-tenant provisioning and keys, and an
  egress path that tenant workloads cannot bypass.
- **Self-hosted:** genuinely enforceable only when the agent cannot reach the
  provider directly, or when provider credentials are held solely by the gateway
  and the network blocks direct access.
- Until egress is controlled and demonstrated, both models are packaging, not
  enforcement. Do not describe either as enforceable.

### 13.11 Phase 6 implementation status

| Component | File | Status |
|---|---|---|
| Shared authorization contract | `src/tools/contract.ts` | IMPLEMENTED AND TESTED |
| Versioned, deny-by-default manifest | `src/tools/manifest.ts` | IMPLEMENTED AND TESTED |
| `send_email` descriptor and single validator | `src/tools/sendEmail.ts` | IMPLEMENTED AND TESTED |
| HTTP and MCP lookup through the manifest | `src/gateway.ts` | IMPLEMENTED AND TESTED |
| Fail-closed SDK client | `src/sdk/client.ts` | IMPLEMENTED AND TESTED |
| Protected-tool wrapper | `src/sdk/protectedTool.ts` | IMPLEMENTED AND TESTED |
| LangGraph-shaped node (no dependency) | `src/sdk/langgraph.ts` | IMPLEMENTED AND TESTED for the node shape |
| Signed decision verification | `src/security/decisionSigning.ts`, `src/sdk/client.ts` | IMPLEMENTED AND TESTED |
| Published SDK package / cross-language conformance | — | NOT IMPLEMENTED |

The manifest is the single allow-list: an HTTP or MCP call whose tool is not in
`createGatewayToolManifest()` is blocked with `TOOL_NOT_REGISTERED`. Both adapters
normalize to the same envelope and call the same descriptor validator, so adding a
tool cannot accidentally create a second, weaker validation path. The reference
SDK is a client of that same contract; it does not evaluate policy and has no local
allow fallback.

### 13.12 Phase 7 stdio bridge threat model

The bridge (`src/mcp/stdioBridge.ts`, `src/mcp/stdio.ts`) exists so a real MCP host
(Claude Desktop, Cursor, OpenCode) can reach the gateway. It is a relay, not a
second policy engine.

- **No local allow path.** Every `tools/call` is forwarded to `POST /v1/mcp`; the
  gateway decision is the only decision. The bridge does not read the manifest and
  cannot authorize anything itself.
- **Agent token stays in the host environment.** It is read from `AEG_AGENT_TOKEN`
  and placed in the `Authorization` header of the outbound request; it is never a
  tool argument, never echoed to stdout, and never returned in a tool result.
- **Transport guard.** HTTPS is required unless the gateway is loopback/private,
  redirects are refused, frames are capped at 1 MiB, and there is a default 10 s
  timeout, so a hung or redirecting gateway cannot be treated as success.
- **Fail-closed on any error.** Unreachable, timeout, non-2xx, non-JSON or a
  mismatched response id all become an `isError` tool result with a `BLOCK`
  decision, so the model cannot mistake a transport failure for a send.
- **No secret in the generated host config beyond the development token.**
  `scripts/setup-mcp.ts` writes the development agent token with mode `0600` where
  supported; production must inject the token from a secret broker.
- **Bypass is out of scope for the bridge.** A host that also holds its own provider
  credential and calls the provider directly is not stopped by the bridge; egress
  control or credential custody is required.

### 13.13 Phase 8 supervision and approval status

| Component | File | Status |
|---|---|---|
| Supervised-task schema and RLS | `db/migrations/006_supervision.sql` | IMPLEMENTED AND TESTED on PGlite |
| Task upsert/list/status and limits | `src/supervision/store.ts` | IMPLEMENTED AND TESTED |
| Durable approval lifecycle | `src/approvals/store.ts` | IMPLEMENTED AND TESTED |
| Bounded approval summary | `src/approvals/summary.ts` | IMPLEMENTED AND TESTED |
| Enforcement integration | `src/enforcement/service.ts` | IMPLEMENTED AND TESTED |
| Approval-linked audit event | `src/enforcement/audit.ts`, `src/audit/store.ts` | IMPLEMENTED AND TESTED |
| Admin task/approval routes and scopes | `src/admin/router.ts`, `src/identity/adminStore.ts` | IMPLEMENTED AND TESTED |
| Operator console (`/console`) | `src/admin/console.ts`, `src/gateway.ts` | IMPLEMENTED AND TESTED (HTTP/CSP); browser UX not automated |
| Operator CLI | `scripts/approvals.ts` | IMPLEMENTED (thin client over tested admin routes) |
| Read-time expiry | `src/approvals/store.ts` | IMPLEMENTED AND TESTED |
| Approval retention purge | `src/maintenance/retention.ts` | IMPLEMENTED AND TESTED |
| End-user approval UI / login | — | NOT IMPLEMENTED |
| Objective inference / hidden-reasoning analysis | — | NOT IMPLEMENTED (objective is operator-supplied) |

Supervision is a pre-execution gate: it runs after the signed permission and the
Cedar policy allow, so it can only narrow an action. Limits are derived
from the operation ledger (`max_tool_calls` counts operations; repetition counts
identical `(org, task, request_hash)` rows). Approval matching deliberately ignores
the idempotency key so a retry after approval still resumes, while the stored
`request_hash` prevents approving a different message. An approval is consumed
atomically before the side effect. Approval summaries store the proposed message
content for the human reviewer; that is intentionally separate from the hash-only
enforcement audit and is a PII-bearing table. Decided approvals are purged by
retention after `APPROVAL_RETENTION_DAYS`; live pending approvals are kept.

### 13.14 Phase 9 operator console and approval lifecycle

- **The console is static HTML over the existing admin API.** It has no server-side
  state, no local policy and no embedded credential. Every list/decision is an
  authenticated admin request; the page cannot authorize anything the API would
  not.
- **The admin token stays in the tab.** It is entered by the operator, stored in
  `sessionStorage`, and sent only to the same origin. The page is served with
  `Cache-Control: no-store`; the token is not in the URL, HTML or logs.
- **CSP is nonce-based.** Each response gets a fresh nonce used by the inline
  script and style. The policy is `default-src 'none'; script-src 'nonce-…';
  style-src 'nonce-…'; connect-src 'self'; frame-ancestors 'none'`. There is no
  `unsafe-inline` script exception and no external asset.
- **Expiry is authoritative on read.** `expireStale` transitions `pending` and
  `approved` rows past `expires_at` to `expired` before list/get/decide, and a
  failed decision re-reads the true status. An expired approval cannot be
  approved and is never listed as pending.
- **Retention is bounded and chain-safe.** `runRetention` expires stale rows and
  deletes only `rejected`/`expired`/`consumed` approvals older than the window. It
  never deletes audit events, administrator audit events or live pending work.
- **Not a substitute for end-user identity.** The console and CLI are
  admin-credential operator surfaces; there is still no end-user login, delegated
  approver model or self-service dashboard.
- **Bypass remains out of scope.** An operator with an admin credential can
  approve anything their scopes allow; the control is authentication, scope and
  audit, not separation of duties between two humans.

### 13.15 Phase 10 policy, signatures, retry and observability

| Component | File | Status |
|---|---|---|
| Real Cedar engine, preparse, simulation, versioning | `src/policy/cedar.ts` | IMPLEMENTED AND TESTED |
| Cedar policy and schema assets | `src/policy/send_email.cedar`, `src/policy/schema.cedar.json` | IMPLEMENTED AND TESTED |
| Scoped active-policy endpoint | `src/admin/router.ts` (`GET /v1/admin/policy`) | IMPLEMENTED AND TESTED |
| Decision signing and verification | `src/security/decisionSigning.ts` | IMPLEMENTED AND TESTED |
| Decision public-key endpoint | `src/gateway.ts` (`GET /v1/gateway/decision-key`) | IMPLEMENTED AND TESTED |
| SDK signature enforcement | `src/sdk/client.ts` | IMPLEMENTED AND TESTED |
| Explicit retry/reconcile directive | `src/enforcement/retryPolicy.ts`, `src/enforcement/service.ts` | IMPLEMENTED AND TESTED |
| Request/decision metrics (JSON + Prometheus) | `src/observability/telemetry.ts`, `src/admin/router.ts` | IMPLEMENTED AND TESTED |
| W3C trace context into audit detail | `src/observability/telemetry.ts`, `src/gateway.ts`, `src/enforcement/service.ts` | IMPLEMENTED AND TESTED |
| Adversarial/bypass matrix | `test/phase14.adversarial.test.ts` | IMPLEMENTED AND TESTED |
| Enforcement-path benchmark | `scripts/benchmark.ts`, `evidence/benchmark.txt` | IMPLEMENTED (reproducible microbenchmark) |
| Policy authoring UI / hot reload / distributed policy store | — | NOT IMPLEMENTED |
| External trace/metrics exporter | — | NOT IMPLEMENTED (endpoints and headers are the integration points) |
| Publishable SDK / cross-language conformance | — | NOT IMPLEMENTED |
