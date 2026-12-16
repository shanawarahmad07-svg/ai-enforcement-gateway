# DEVELOPMENT STATUS

Last updated: 2026-12-12
Current phase: **Phase 10 Cedar, signed decisions, retry contract and observability**
Production readiness: **NOT production ready** (see §9)
Requested end-state architecture: **partially started; tracked in §10**

This file is the implementation log. The per-limitation classification and
evidence mapping is in `REMEDIATION_PLAN.md`. The control design and runbooks are
in `SECURITY_ARCHITECTURE.md`.

---

## 1. Completed work

### Phase 0 — Audit

- Confirmed the workspace contained no prior enforcement gateway.
- Documented environment constraints at the time: no Docker, no server PostgreSQL, no `psql`, no Go, no git; Node.js 26 and npm were available. Git (portable) and a Node 24 runtime for CI parity were added later; server PostgreSQL is exercised by GitHub Actions.
- Chose TypeScript/Node.js and PostgreSQL.
- Wrote `PHASE0_AUDIT.md` with the audit and plan.

### Phase 1 — Enforcement MVP

- `POST /v1/tools/send_email` HTTP endpoint.
- Strict request validation: 64 KiB cap, JSON-only, unknown fields rejected, email syntax/length/control-character checks, CRLF/header-injection rejection, recipient cap.
- Deterministic rule: `draft_only` → `BLOCK` (`TASK_DRAFT_ONLY`); `send_allowed` → `ALLOW`.
- Execution through a gateway-held credential, with a real counting Gmail mock on a separate port.
- PostgreSQL audit schema with per-organization hash chain.
- Decision audit written **before** downstream execution; audit failure refuses execution (fail closed).
- Separate `decision` and `execution` audit events.
- Execution statuses `EXECUTED`, `FAILED`, `UNKNOWN`.
- Audit inspection/verification CLI.
- `GET /healthz`, `GET /readyz`.

### Phase 2 — Security foundations

- **Signed permission records.** Ed25519 over canonical JSON, with `permission_id`, org, agent, task, permission, actions, issuer, `kid`, nonce, `issued_at`, `expires_at`, `max_uses`.
- **Use-time verification.** Stored signature and columns are re-verified on every use.
- **Trusted issuer keys.** Public keys loaded from `PERMISSION_PUBLIC_KEYS(_PATH)`; unknown keys rejected.
- **Permission administration.** Register/revoke through the admin API; idempotent registration; permission-id conflict rejection.
- **Atomic usage limits.** `max_uses` consumed under a row lock after policy ALLOW and the idempotency claim.
- **Idempotency.** `Idempotency-Key` ledger with replay, conflict and in-progress handling.
- **Coverage reporting.** `PROTECTED` / `UNPROTECTED` / `UNKNOWN`, with explicit limitations.
- **MCP endpoint.** HTTP JSON-RPC `initialize`, `ping`, `tools/list`, `tools/call` through the same enforcement service.
- **Issuer CLI.** Local Ed25519 keypair and permission signing.

### Phase 3 — Credential and identity security

- **Scoped agent identities.** `agents` and `agent_credentials` tables. Each credential has a UUID, peppered hash, scopes, optional signing public key, optional expiry, revocation and last-used metadata. The pepper is a server-side secret.
- **Token format and storage.** `aeg_<uuid>_<secret>`; only `HMAC-SHA-256(pepper, token)` is stored. Tokens are shown once.
- **Request-time checks.** Agent active state, credential revocation, credential expiry, scopes, optional IP allow-list, and optional Ed25519 request signing are enforced on every request.
- **Cross-agent binding.** The authenticated identity comes from the credential row; permission org/agent binding is checked afterwards. A valid token for agent B cannot use agent A's permission.
- **Ed25519 request signatures.** Signature covers protocol version, method, path, timestamp, nonce and body hash. Malformed signatures, wrong algorithm headers, stale timestamps and replays are rejected. Nonces are consumed atomically in `request_nonces`.
- **Issuer key lifecycle.** `issuer_keys` stores `kid`, public key, status (`active` / `retired` / `revoked`) and validity windows. Retirement preserves legitimate unexpired permissions; revocation rejects them immediately.
- **Scoped administrator identities.** `ADMIN_KEY` removed and startup rejects it. `admin_credentials` stores scoped, expiring, revocable credentials. Routes require explicit scopes.
- **Admin rate limiting and failure logs.** Per-credential request limiting and per-source/token authentication-failure limiting, with structured `admin_auth_failed` logs that never contain the token.
- **Secrets abstraction.** `env`, `file` and `http` providers; required-secret validation; no secret values in errors or logs.
- **Development bootstrap.** `npm run identity:init` generates local secrets and a scoped development credential; `config/agents.json`, `.env`, `config/public-keys.json` and `.data/` are git-ignored.
- **Optional issuer service.** `src/issuerServer.ts` separates signing from the gateway, uses the secrets layer, and refuses group/world-readable POSIX key files.
- **Documentation.** `SECURITY_ARCHITECTURE.md` documents the model, signing string, rotation runbook, migration instructions and remaining limitations.

### Phase 4 — Production hardening

- **Production config profile (`src/config.ts`).** `APP_ENV=production` fails closed unless: signed agent auth is required, credential expiry is required, `DATABASE_URL` is set, `SECRETS_PROVIDER` is not `env`, TLS is configured in-listener or a trusted proxy terminates it with `TRUSTED_PROXY_CIDRS`, the listener binds to loopback/private, rate limiting uses the database backend, the agent auth-failure limit is positive, the bootstrap token expires within 1 hour, and `ADMIN_KEY` is absent.
- **Versioned migrations (`src/db/database.ts`, `db/migrations/`).** `schema_migrations` records a SHA-256 checksum per applied file; each migration and its checksum row run in one transaction; editing an applied migration aborts startup. Added `004_production_hardening.sql`.
- **Tenant-scoped administrators.** `admin_credentials.org_id`; scoped admins are confined to their org on audit, permissions, operations, agents and credential routes; global-only routes return `GLOBAL_ADMIN_REQUIRED`.
- **Administrator audit chain (`src/audit/adminStore.ts`).** Separate per-chain hash chain and head table; admin mutations append ATTEMPT and outcome events; `GET /v1/admin/admin-audit` and `/verify`.
- **Dual-pepper rotation.** `CREDENTIAL_PEPPER_PREVIOUS` verifies old hashes and rehashes on successful authentication for both agent and admin credentials.
- **Shared rate limiter (`src/security/rateLimit.ts`).** Async `RateLimiter` interface with the in-memory limiter and an atomic PostgreSQL upsert limiter shared across replicas.
- **Write-ahead decision audit ordering.** Decision audit is written before the permission use is consumed; consumption failures append an execution-failure event.
- **Provider reconciliation (`src/reconciliation/service.ts`).** Gateway sends the operation id as the provider idempotency key; `POST /v1/admin/operations/:id/reconcile` queries the provider by that key and never re-sends.
- **TLS/mTLS listener (`src/server/httpServer.ts`).** HTTPS listener with certificate/key, optional CA and `MTLS_REQUIRED` rejecting missing/untrusted client certificates.
- **Remote signer (`HttpPermissionSigner`).** The issuer process can delegate signing to an HTTPS broker without holding key material; the interface is testable with a mock.
- **External audit export (`src/audit/export.ts`).** HMAC-SHA-256 signed batches with a persisted, idempotent checkpoint; `POST /v1/admin/audit/export`.
- **Retention (`src/maintenance/retention.ts`).** Scheduled purge of expired nonces, expired rate-limit buckets and old `EXECUTED`/`FAILED` operations; `PENDING`/`UNKNOWN` operations are kept for reconciliation. Audit and admin-audit history are never deleted.
- **IPv6 IP allow-listing.** Exact addresses and CIDR ranges, including `::/0`, with no accidental IPv4/IPv6 confusion.
- **HTTP secrets-provider contract test.** The `http` provider is exercised against a local broker, including bearer auth and missing-secret handling. Bearer-carrying service URLs (secrets broker, remote signer, downstream provider) reject cleartext `http` to any non-loopback/non-private host.

### Phase 5 — Hardening the remaining code-side gaps

- **Outbound redirects are refused.** Every bearer-carrying outbound call (Gmail send/lookup, HTTP secrets broker, remote permission signer, audit export) uses `redirect: 'error'`. A malicious or compromised endpoint cannot redirect the gateway's credential to a third party.
- **Forwarded TLS and client addressing.** `Strict-Transport-Security` is emitted only when the response really is delivered over TLS. `TRUSTED_PROXY_CIDRS` restricts which peers may assert `X-Forwarded-Proto`; production rejects `TRUST_PROXY_TLS_TERMINATION=true` without a proxy range, and the gateway returns `UNTRUSTED_PROXY` to direct connections that bypass the proxy. Behind a trusted proxy, IP allow-listing and per-source rate limits use the rightmost non-proxy `X-Forwarded-For` address instead of the proxy's own address.
- **Audit-export replay resistance.** Exported batches carry `generated_at` and a fresh nonce (also in `x-aeg-timestamp` / `x-aeg-nonce`); `auditExportIsFresh` gives receivers a bounded-age check, and `ExportReplayGuard` is a bounded in-process nonce store that rejects duplicates inside the window. A multi-replica receiver still needs a shared store.
- **Idempotent replays are audited.** A replayed operation now appends an `IDEMPOTENT_REPLAY` event (with the stored operation id and status) to the organization's enforcement chain and returns `replay_event_id`, so repeated access to privileged results is visible.
- **Agent authentication-failure rate limiting.** `AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` (default 60) is enforced before authentication for the calling address, so credential guessing cannot write unbounded audit rows. Exceeding it returns HTTP 429 `AUTH_RATE_LIMITED`.
- **Final revocation re-check.** `EnforcementService` re-checks that the authenticated agent credential is still active immediately before the side effect; a credential or agent revoked during a request fails closed with `CREDENTIAL_REVOKED_DURING_REQUEST` and an execution-failure audit event.
- **Bootstrap removal tooling.** `npm.cmd run bootstrap:remove` lists administrator credentials, revokes every active `bootstrap` credential, refuses to report success when none existed, and prints the required environment cleanup step.
- **PostgreSQL row-level security (defense in depth).** Migration `005_tenant_rls.sql` enables and forces policies on `permission_records`, `operations`, `audit_events`, `audit_chain_head` and `agents`. `withTenant()` pins `aeg.tenant_id` with `SET LOCAL` for the tenant-scoped store paths; policies are permissive only when no tenant is pinned, so migrations and global-admin maintenance continue to work. Tested on PGlite with a non-superuser role; superusers bypass RLS by design.

### Phase 7 — Stdio MCP bridge and one-command setup

- **Stdio bridge (`src/mcp/stdioBridge.ts`).** Relays JSON-RPC to `POST /v1/mcp`; no policy, no local executor. Requires HTTPS unless the gateway is loopback, refuses redirects, caps frames at 1 MiB and applies a 10 s default timeout.
- **Fail-closed relay.** Unreachable gateway, timeout, non-2xx, non-JSON or mismatched response id becomes an `isError` tool result with a `BLOCK` decision; the agent token is read from the host environment and never written to stdout.
- **Real entrypoint (`src/mcp/stdio.ts`).** Sequential request queue; stdout carries only JSON-RPC frames; logs go to stderr; reads `.env` from the working directory and repo root.
- **Server-side defaults.** `AEG_DEFAULT_TASK_ID` and `AEG_DEFAULT_PERMISSION_ID` are injected by the bridge, so the model does not handle permission IDs; explicit values still go through gateway validation.
- **Deterministic retries.** `AEG_MCP_IDEMPOTENCY_MODE=deterministic` derives the key from `{method, params}`, so a retried tool call replays instead of re-sending.
- **One-command installer (`scripts/setup-mcp.ts`).** Emits or installs a `mcpServers`/`mcp.servers` entry for Claude Desktop, Cursor or OpenCode; preserves unrelated settings and backs up the file it changes; `--install all` skips clients that are not installed.
- **Development helpers.** `npm run mcp:grant` signs and registers a development permission; `npm run mcp:smoke` exercises initialize/list/call against a live gateway and sends once through the Gmail mock.
- **Evidence.** `evidence/phase7-run.txt` (12 tests) and `evidence/phase7-e2e.txt` (grant → smoke → real stdio process).

### Phase 8 — Task supervision and approval gates

- **Supervised tasks (`db/migrations/006_supervision.sql`, `src/supervision/`).** A tenant-scoped record stores the user's objective, the executing agent, optional `max_tool_calls` and `max_duration_seconds`, an optional `approval_actions` list and a `repetition_threshold`.
- **Limit enforcement.** Before claiming an operation, the enforcement service checks task status, agent binding, duration and the operation count. A violation is an audited `BLOCK` (`TASK_NOT_ACTIVE`, `TASK_TOOL_CALL_LIMIT`, `TASK_DURATION_LIMIT`, `TASK_AGENT_MISMATCH`).
- **Repetition detection.** Identical calls are counted by `(org, task, request_hash)` in the operation ledger; once the threshold is reached the next identical call is blocked with `REPETITION_LIMIT` and never reaches the provider.
- **Approval gates (`src/approvals/`).** A task can require approval for `send_email`. The first call returns `202 REQUIRE_APPROVAL` with an `approval_id`, writes a `REQUIRE_APPROVAL` audit event and does not execute or consume a permission use.
- **Durable, exact, single-use approvals.** Matching is by `(org, agent, task, permission, tool, request_hash)`, so a retry with a fresh `Idempotency-Key` still resumes the approved action. Approval is consumed atomically before the send; rejected requests block identical retries; expired requests are replaced.
- **Human review data.** The approval summary stores recipients, subject and a bounded 2,000-character body preview so a human can decide. This is deliberately separate from the hash-chained audit log.
- **Admin API.** Tenant-scoped routes for creating/listing/completing supervised tasks, reading activity, listing approvals and approving/rejecting them, with `supervision:*` and `approvals:*` scopes and admin-audit entries.
- **Fail-closed supervision.** A supervision or approval store outage refuses execution. `REQUIRE_SUPERVISED_TASK=true` refuses any task with no supervision record.
- **Evidence.** `evidence/phase8-run.txt` (7 tests).

### Phase 9 — Operator console and approval lifecycle

- **Operator console (`src/admin/console.ts`, `GET /console`).** A self-contained HTML page for listing supervised tasks and pending approvals and for approving/rejecting them. It is served under a per-response nonce-based Content-Security-Policy (`default-src 'none'`, `connect-src 'self'`, `frame-ancestors 'none'`), with `Cache-Control: no-store`.
- **No embedded credential.** The page holds no token. The operator enters an admin token into the tab; it is kept in `sessionStorage` and sent only to the same origin via the existing authenticated admin API. It cannot authorize anything without that API.
- **Operator CLI (`scripts/approvals.ts`, `npm run approvals`).** `list`, `tasks`, `approve`, `reject` and `complete` commands read the token from `AEG_ADMIN_TOKEN`/`ADMIN_BOOTSTRAP_TOKEN` and never print it.
- **Authoritative expiry (`ApprovalStore.expireStale`).** Pending and approved requests past `expires_at` become `expired` before list/get/decide, so an expired request cannot be approved or shown as pending. A retry after expiry creates a fresh request.
- **Retention covers approvals.** `runRetention` expires stale rows and purges `rejected`/`expired`/`consumed` approvals after `APPROVAL_RETENTION_DAYS` (default 30). Live pending approvals and the hash-chained audit history are never purged by this job.
- **Evidence.** `evidence/phase9-operations.txt` (5 tests) and `evidence/phase9-console.txt` (4 tests).

### Phase 10 — Cedar, signed decisions, retry contract and observability

- **Real Cedar (`src/policy/cedar.ts`, `send_email.cedar`, `schema.cedar.json`).** The official `@cedar-policy/cedar-wasm` engine is pinned at `4.15.0`. Policy and schema are loaded from files at startup, parsed, validated in `strict` mode and preparsed; evaluation uses `statefulIsAuthorized` for lower latency. Only a matching `permit` allows the call; all other outcomes are denied. The policy version is `cedar-<sdk>-<hash16>` and is recorded as `policy_id`/`policy_version` on every decision audit event. `GET /v1/admin/policy` exposes the active policy to `policy:read`. Simulation evaluates a case set through the same engine.
- **Signed decisions (`src/security/decisionSigning.ts`).** A dedicated Ed25519 key signs the canonical JSON of every enforcement response plus `decision_signed_at`. `GET /v1/gateway/decision-key` publishes the key id and public key. An SDK configured with `decisionPublicKey` verifies every decision and converts any missing/invalid/unexpected-key signature into a fail-closed `BLOCK` (`DECISION_SIGNATURE_INVALID`). Production refuses to start without a decision key.
- **Explicit retry contract (`src/enforcement/retryPolicy.ts`).** Every response carries `retry { allowed, reconcile_required, reason }`. An ambiguous provider outcome is `OUTCOME_UNKNOWN` + `reconcile_required: true`; a definitive ALLOW is `ALREADY_EXECUTED`; a provider rejection is `PROVIDER_REJECTED`. No outcome permits a blind retry. The SDK's ambiguous-ALLOW normalization is a fail-closed reconcile-required result.
- **Observability (`src/observability/telemetry.ts`).** Bounded in-process counters for requests by status class, decisions by reason code and latency sum/count/max; authenticated JSON at `GET /v1/admin/metrics` and Prometheus text at `GET /v1/admin/metrics/prometheus`, both requiring `metrics:read`. Valid W3C `traceparent` values are continued, a new span id is issued and echoed, and the `trace_id` is stored in enforcement audit details.
- **Adversarial matrix (`test/phase14.adversarial.test.ts`).** Hostile body parsing (malformed, duplicate keys, prototype-pollution shapes, control characters, deep nesting, random bytes, oversized) never produces a 5xx or leaks a stack trace; path/method/MCP bypass attempts do not execute; cross-agent/org/revoked/expired permissions are blocked; idempotency-key reuse with different content is rejected; Cedar denies lookalike and injected permission values.
- **Benchmark (`scripts/benchmark.ts`, `npm run benchmark`).** Reproducible CPU-path measurement written to `evidence/benchmark.json`/`.txt`; explicitly excludes PGlite, sockets and the provider.
- **Evidence.** `evidence/phase10-cedar.txt` (8), `evidence/phase11-signed.txt` (6), `evidence/phase12-retry.txt` (4), `evidence/phase13-telemetry.txt` (4), `evidence/phase14-adversarial.txt` (5) and `evidence/benchmark.txt`.

### Phase 10.1 — Infrastructure validation harness

This does not change enforcement. It turns the infrastructure-blocked rows into
runnable checks with an evidence file each, so the gaps are measurable instead of
asserted.

- **`scripts/validate-infra.ts`** — six commands. `pg` creates a `gateway_owner`
  role and a `NOBYPASSRLS` `gateway_app` role, runs every migration through the
  `pg` adapter, and asserts that RLS is enabled *and forced*, that a pinned
  tenant sees only its own rows, and that cross-tenant `UPDATE`/`DELETE` affect
  zero rows. `secrets` exercises `SECRETS_PROVIDER=http` against a live broker
  including revocation failing closed. `signer` signs through an HTTP signer and
  verifies against the issuer public key. `audit-export` proves HMAC, freshness,
  replay rejection (409), tamper rejection (401) and checkpoint advance.
  `mtls` runs a real X.509 chain on the gateway listener. `pki` generates the
  throwaway certificates.
- **`infra/`** — a `postgres:16` compose service, a secrets broker (file, Vault
  KV v2 and Infisical backends), an HTTP signer (file and PKCS#11 backends), an
  audit-export receiver that imports the repo's own verifier, a Caddy profile for
  proxy TLS termination, an idempotent `provision-ubuntu.sh` and an R2
  object-lock sync script.
- **CI** — `.github/workflows/ci.yml` starts a `postgres:<major>` container
  whose major matches the runner's `pg_dump` (hosted runner images change
  Ubuntu and with it the preinstalled PostgreSQL client), runs the `pg` checks
  and the backup/restore drill against it, runs the sidecar/mTLS checks and a
  5,000-iteration fuzz smoke, and commits the evidence. `fuzz-nightly.yml` runs
  four seeds at 50,000 iterations.
- **`scripts/fuzz-parsers.ts`** — randomized (not coverage-guided) fuzzing of
  `validateSendEmailRequest`, `validatePermissionPayload`, `evaluateSendEmail`
  and `canonicalJson`, with the failing input and seed written to
  `evidence/fuzz-failure.json`.

Status: **IMPLEMENTED AND TESTED** for `pg` in CI (server PostgreSQL matched to
the runner's `pg_dump`, 11/11 checks, `evidence/infra-pg-ci.txt`, versions in
`evidence/infra-pg-setup-ci.txt`), and for `secrets`, `signer`,
`audit-export`, `mtls` and 10,000 fuzz iterations
(`evidence/infra-secrets.txt`, `infra-signer.txt`, `infra-audit-export.txt`,
`infra-mtls.txt`, `fuzz.txt`). The `pg` check could not run on this machine (no
Docker, no server PostgreSQL, no VC++ runtime for portable PostgreSQL binaries),
so it was first de-risked on PGlite with a genuine non-superuser role
(`SET ROLE gateway_app`, `is_superuser=off`, `rolbypassrls=false`; scoped read 1
row, cross-tenant update/delete 0 rows) and then executed against real server
PostgreSQL by the GitHub Actions `postgres-rls` job. HSM/KMS remains **BLOCKED**:
the PKCS#11 backend exists but no token signed in this environment and the signer
reports `hsm_validated: false`.

---

## 2. Automated test results

Command: `npm.cmd test`
Result: **126 passed, 0 failed** (see `evidence/test-run.txt`).
One earlier combined attempt was interrupted by a PGlite initialization hang
(environment, not a failing assertion); the Phase 4 suite was re-run alone in
`evidence/phase4-rerun.txt` (16/16) before the clean full run was recorded.

| Suite | Tests | Result |
|---|---|---|
| `test/phase1.enforcement.test.ts` | 6 | PASS |
| `test/phase1.security.test.ts` | 5 | PASS |
| `test/phase1.audit.test.ts` | 2 | PASS |
| `test/phase1.execution.test.ts` | 2 | PASS |
| `test/phase2.storage.test.ts` | 2 | PASS |
| `test/phase2.test.ts` | 6 | PASS |
| `test/phase3.identity.test.ts` | 12 | PASS |
| `test/phase4.hardening.test.ts` | 16 | PASS |
| `test/phase5.hardening.test.ts` | 9 | PASS |
| `test/phase6.sdk.test.ts` | 10 | PASS |
| `test/phase7.mcpStdio.test.ts` | 12 | PASS |
| `test/phase8.supervision.test.ts` | 7 | PASS |
| `test/phase9.operations.test.ts` | 5 | PASS |
| `test/phase9.console.test.ts` | 5 | PASS |
| `test/phase10.cedar.test.ts` | 8 | PASS |
| `test/phase11.signedDecisions.test.ts` | 6 | PASS |
| `test/phase12.retry.test.ts` | 4 | PASS |
| `test/phase13.telemetry.test.ts` | 4 | PASS |
| `test/phase14.adversarial.test.ts` | 5 | PASS |

Type check: `npm.cmd run typecheck` — no errors (`evidence/typecheck.txt`).

CI parity: the same suite runs on `ubuntu-latest` with Node 24 in GitHub Actions
(`.github/workflows/ci.yml`, job `typecheck + tests (node 24, ubuntu)`), and
passes there as well. Node 24 treats a bare directory argument to `node --test`
as a module path, so the script passes an explicit `test/*.test.ts` glob; that
was reproduced against a local Node 24.24.0 before the fix.

Test isolation: `package.json` sets `--test-timeout=300000` and the suite runs
with `--test-concurrency=1`. PGlite initialization is slow on this Windows host
(roughly 10–35 seconds per process, and occasionally much longer when a cold
WASM compile coincides with antivirus scanning), so individual tests can be slow
without indicating a gateway slowdown. Temp-directory cleanup retries because
Windows can briefly keep PGlite files open after a child process exits;
`AEG_TEST_STRICT_CLEANUP=1` turns a cleanup failure back into a test failure.

### Phase 4 security tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Production profile | A complete production env loads and forces signed auth, expiry, database rate limiting and a ≤1h bootstrap. Missing `DATABASE_URL`, `SECRETS_PROVIDER=env`, no TLS, a public bind, disabled signed auth/expiry, memory rate limiting, `ADMIN_KEY`, or a 2h bootstrap are each rejected. |
| HTTP secrets provider | A local HTTP broker serves required secrets with bearer auth; the gateway loads them and no value is written to output. |
| Pepper rotation | A credential hashed with the old pepper authenticates via the new pepper and is rehashed; the old pepper then fails. Applies to agent and admin credentials. |
| Shared rate limiter | Two limiter instances share one window; the third call is denied with a retry hint; a fresh window resets. |
| Admin audit chain | Two appended events verify; modifying an event's details yields `EVENT_HASH_MISMATCH` at the correct sequence. |
| Retention | Expired nonces, old operations and expired buckets are purged; the audit event survives. |
| IPv6 allow-list | Exact addresses, `/32`, `/64`, `::1`, `::/0` and IPv4 CIDR behave correctly. |
| Migration drift | Re-running an edited applied migration aborts startup. |
| Remote signer | A mock HTTPS signer returns a valid signature verified against the issuer public key; no private key is loaded in the caller. |
| External export | An HMAC-signed batch is accepted; a wrong secret fails verification; a second export is idempotent and does not advance the checkpoint. |
| TLS/mTLS | A trusted client certificate is accepted; a missing one is rejected when mTLS is required. |
| Tenant-scoped admin | A tenant admin reads only its own org, is denied another org, is denied a global-only route and is denied a mutation. |
| Default expiry | An agent credential issued without a TTL receives a non-null `expires_at`. |
| Admin audit route | The bootstrap administrator's mutations appear in a verifiable admin chain. |
| Reconciliation | An `accept_then_error` provider call yields `UNKNOWN`; reconciliation finds the stored message and the provider count stays at one. |

### Phase 5 security tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Proxy trust and HSTS | Forwarded `https` is believed only from a configured proxy range; a direct non-proxy peer is `UNTRUSTED_PROXY`; a TLS listener is treated as secure without headers. The effective client address is the rightmost non-proxy `X-Forwarded-For` entry; leftmost spoofed entries and untrusted peers fall back to the transport address. |
| Production proxy validation | `TRUST_PROXY_TLS_TERMINATION=true` without `TRUSTED_PROXY_CIDRS` is rejected in production; an invalid CIDR is rejected; a valid plan loads. |
| Redirect refusal | A provider/broker that answers 302 cannot deliver the bearer token to the redirect target; the target receives zero requests. |
| Export replay resistance | Exported batches contain `generated_at` and a unique nonce; freshness accepts a current batch, rejects a stale one, and successive exports differ. A `ExportReplayGuard` accepts the first batch, rejects the duplicate as `REPLAYED`, rejects a stale copy and accepts the next batch. |
| PostgreSQL RLS | A non-superuser role pinned to org A sees only org A rows and cannot insert an org B row; the `withTenant()` helper pins context without error. |
| Agent auth-failure limiting | Two failed token attempts return 401; the third returns 429 `AUTH_RATE_LIMITED` before authentication can write more audit rows. |
| Replay audit | A second call with the same `Idempotency-Key` returns `idempotent_replay` and writes an `IDEMPOTENT_REPLAY` event matching `replay_event_id`. |
| Bootstrap revocation | After the bootstrap credential is revoked, it can no longer authenticate (`ADMIN_CREDENTIAL_REVOKED`). |
| Mid-request revocation | `isCredentialActive` returns false after revocation, which the enforcement service uses to fail the request closed. |

### Phase 6 adapter and SDK tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Manifest validation | Duplicate registration, invalid tool names and invalid versions are rejected; `send_email` is listed with its required scope. |
| Deny-by-default lookup | `assertRegistered` throws for an unknown name; both HTTP and MCP return `TOOL_NOT_REGISTERED` for an unregistered tool. |
| One validator | The manifest reuses `validateSendEmailRequest`; unknown fields are rejected through the descriptor, so there is no weaker second input path. |
| SDK fail-closed | An unreachable gateway returns BLOCK (`GATEWAY_UNREACHABLE`/`GATEWAY_TIMEOUT`) with no execution; an inconsistent ALLOW becomes `GATEWAY_RESPONSE_INVALID`. |
| SDK transport safety | A plaintext non-loopback base URL and an empty token are rejected; HTTPS and loopback HTTP are accepted. |
| Allowed path | `invoke` returns ALLOW/EXECUTED and increments the provider send count exactly once; a replay returns `idempotent_replay` without a second send. |
| Blocked path | A `draft_only` permission and an unregistered tool return BLOCK and never contact the provider. |
| Wrapper semantics | A gateway-executed ALLOW does not trigger the local executor; an authorize-only ALLOW does; BLOCK/FAILED/UNKNOWN/PENDING never do. |
| LangGraph-shaped node | A `(state) => stateUpdate` node produces the same decision fields and never executes on a blocked state. |
| Adapter equivalence | HTTP and MCP return the same decision and reason code for the same manifest entry. |

### Phase 8 supervision and approval tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Task record and activity | A supervised task stores the objective and appears in the activity view with one `EXECUTED` `send_email` operation. |
| Tool-call limit | With `max_tool_calls: 1`, the first send executes and the second returns `BLOCK TASK_TOOL_CALL_LIMIT`; the provider count increases by exactly one. |
| Repetition limit | With `repetition_threshold: 2`, two identical calls execute and the third returns `BLOCK REPETITION_LIMIT` with zero additional provider calls. |
| Approval request | A task with `approval_actions: ["send_email"]` returns `202 REQUIRE_APPROVAL`, does not execute, and exposes the pending request with its recipient, subject and body preview. |
| Approval resume | After an admin approval, a retry with a fresh `Idempotency-Key` executes exactly once and the approval becomes `consumed`. |
| Approval audit | The enforcement audit chain contains a `REQUIRE_APPROVAL` event carrying the matching `approval_id`. |
| Rejected approval | A rejected request returns `BLOCK APPROVAL_REJECTED` on retry and never contacts the provider. |
| Completed task | A completed task refuses further calls with `BLOCK TASK_NOT_ACTIVE`. |
| Fail-closed default | With `REQUIRE_SUPERVISED_TASK=true`, a task with no supervision record returns `BLOCK TASK_NOT_SUPERVISED` and does not execute. |

### Phase 9 operator and lifecycle tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Expiry transition | `expireStale` turns pending and approved rows past `expires_at` into `expired` and leaves live rows pending; a second call is a no-op. |
| Read-time accuracy | `list` expires stale rows before applying the status filter, so an expired request is not returned under `pending` and is returned under `expired`. |
| Expired decision | Approving an expired request returns `null`, the row reads as `expired`, and a retry creates a fresh pending request. |
| Retention | `runRetention` expires stale approvals, purges `rejected`/`expired`/`consumed` rows past the window and keeps a live pending approval. |
| Audit preservation | Running retention leaves the `audit_events` row count unchanged. |
| Console policy | `/console` returns HTML with `default-src 'none'`, a script/style nonce, `connect-src 'self'` and `frame-ancestors 'none'`; no `unsafe-inline` script. |
| No credential in page | The HTML contains no admin token, agent token or pepper, and calls the authenticated admin routes. |
| Method safety | A non-GET `/console` request returns 405 with `Allow: GET`. |
| Version markers | `healthz` reports phase 10 and MCP `initialize` reports `0.10.0`. |

### Phase 10 policy, signature, retry, telemetry and adversarial tests (what is actually asserted)

| Requirement | Assertion |
|---|---|
| Real Cedar | `cedar-wasm` 4.x is loaded; the active policy includes a permit and a Cedar action; `send_allowed` returns `CEDAR_ALLOW`. |
| Deny by default | `draft_only` and unknown permissions deny; an empty policy set denies; invalid policy and schema are rejected at construction. |
| Policy version | The version is content-addressed, identical only for identical policy+schema, exposed by `/v1/admin/policy` behind `policy:read`, and recorded on the decision audit event. |
| Decision signature | A signed decision verifies; field tampering, missing signatures, wrong keys and unexpected key ids fail; the gateway publishes its key; the SDK accepts a genuine ALLOW and fails closed for a wrong key or stripped signature. |
| Retry contract | Every status yields an explicit non-retryable directive; an ambiguous send is reconcile-required; an idempotent retry does not send twice; the SDK normalizes an ambiguous ALLOW to a fail-closed reconcile result. |
| Telemetry | Anonymous metrics are 401; `metrics:read` is enforced; counters advance by reason code; Prometheus text matches; a valid `traceparent` is continued/echoed and the audit detail records the same `trace_id`. |
| Adversarial | Hostile bodies never return 5xx or leak stack traces; oversized input is 413; path/method/MCP bypasses do not execute; cross-agent/org/revoked/expired permissions and idempotency reuse are blocked; Cedar denies lookalike/injected permission values. |

### Phase 3 security tests (still asserted)

| Required case | Assertion |
|---|---|
| Revoked issuer key | A permission signed before revocation returns HTTP 403 `ISSUER_KEY_REVOKED`. |
| Expired issuer key | A permission becomes HTTP 403 `ISSUER_KEY_EXPIRED` after the key's `not_after`; the store clock test also verifies `ISSUER_KEY_EXPIRED` and `ISSUER_KEY_NOT_YET_VALID`. |
| Key rotation | An existing validity window is preserved on retirement; a permission signed by key A still executes after A is retired; a new permission signed by key B registers and executes. |
| Invalid signature | A tampered Ed25519 signature returns 401 `REQUEST_SIGNATURE_INVALID`; a stale timestamp returns 401 `REQUEST_TIMESTAMP_INVALID`. |
| Replay | A signed request executes once (200); the identical nonce/signature replayed returns 401 `REPLAY_DETECTED`. |
| Cross-agent credential | Agent B's valid credential gets 403 `PERMISSION_AGENT_MISMATCH` on Agent A's permission. |
| Unauthorized admin | Anonymous and agent-token admin requests return 401; a scoped administrator without `issuer_keys:read` gets 403; repeated failures return 429. |
| Credential leakage | Credential listings, audit JSON and gateway logs contain no token, pepper, Gmail credential or `key_hash`. |
| Concurrent rotation | Concurrent retire/register/resolve all succeed; retirement sets a grace deadline; concurrent registrations are consistent. |
| Expired agent credential | 401 `AGENT_CREDENTIAL_EXPIRED`. |
| Revoked agent credential | 401 `AGENT_CREDENTIAL_REVOKED` immediately after revocation. |

### Existing tests still asserted

- Draft-only block with zero downstream sends; positive control executes exactly once.
- Permission expiry/revocation/org/agent/task binding; usage exhaustion.
- Signature tampering, unknown issuer keys, permission-id conflicts; idempotent replay/conflict.
- Audit chain verification and tamper detection.
- Audit-outage and storage-outage fail-closed behavior.
- MCP enforcement, MCP auth and JSON-RPC errors.
- Direct downstream call without the gateway credential is rejected.
- Coverage report includes `PROTECTED`, `UNPROTECTED` and `UNKNOWN`.

---

## 3. Evidence

Generated by real processes:

- `evidence/phase3-evidence.json` — end-to-end demo output (blocked send, allowed send, idempotent replay, direct bypass, audit verification, coverage, identity metadata).
- `evidence/test-run.txt` — full automated test output (126 tests).
- `evidence/phase4-run.txt` — Phase 4 hardening suite only.
- `evidence/phase4-rerun.txt` — Phase 4 suite re-run alone after one environment-induced PGlite hang in the combined run (16/16 pass).
- `evidence/phase5-run.txt` — Phase 5 hardening suite only.
- `evidence/phase6-run.txt` — Phase 6 manifest/SDK suite only.
- `evidence/phase7-run.txt` — Phase 7 stdio bridge suite only.
- `evidence/phase7-e2e.txt` — grant → smoke → real stdio process.
- `evidence/phase8-run.txt` — Phase 8 supervision/approval suite only.
- `evidence/phase9-operations.txt` — Phase 9 approval expiry/retention suite only.
- `evidence/phase9-console.txt` — Phase 9 operator console suite only.
- `evidence/phase10-cedar.txt` — Phase 10 real-Cedar suite.
- `evidence/phase11-signed.txt` — Phase 10 signed-decision suite.
- `evidence/phase12-retry.txt` — Phase 10 retry-contract suite.
- `evidence/phase13-telemetry.txt` — Phase 10 metrics/tracing suite.
- `evidence/phase14-adversarial.txt` — Phase 10 adversarial/bypass suite.
- `evidence/benchmark.txt` / `evidence/benchmark.json` — enforcement-path microbenchmark.
- `evidence/typecheck.txt` — type-check output.
- `evidence/demo-run.txt` — demo run transcript.

The demo runs the gateway with a scoped credential issued through the admin API, a fresh issuer key, a temp agent registry and a temp PGlite database. Secrets are generated per run and are omitted from the evidence file.

This evidence covers the exact `send_email` paths through the gateway. It is **not** evidence that an agent holding its own downstream provider credential can be blocked, nor evidence of real HSM, a real proxy/CA or customer storage operation. The server PostgreSQL path is covered separately by `evidence/infra-pg-ci.txt`.

---

## 4. Technical decisions

1. **TypeScript on Node.js 24+, executed directly.** `tsc --noEmit` for checking; no transpile/build step.
2. **PostgreSQL everywhere.** PGlite for the test suite; `pg` adapter for `DATABASE_URL`. Server PostgreSQL is exercised by the CI `postgres-rls` job, which applies the migrations and asserts forced RLS on a `NOBYPASSRLS` role.
3. **Opaque self-identifying tokens.** `aeg_`/`adm_` + credential UUID + 256-bit secret. The UUID enables indexed lookup; the peppered hash is still compared in constant time. No JWT complexity or third-party identity platform.
4. **Signed permissions remain the authorization source.** Agents send only a `permission_id`; they cannot mint or alter permission content.
5. **Issuer private key remains outside the gateway.** The gateway holds only public keys. The optional issuer service improves separation, and the remote-signer interface lets a real HSM/KMS hold the key.
6. **Public keys are database-backed with lifecycle state.** This is what makes rotation safe and revocation immediate without invalidating legitimate permissions.
7. **Production forces signed requests and expiry.** Development keeps permissive defaults for test ergonomics; production rejects their disabling at startup.
8. **Write-ahead decision audit.** Audit unavailability on ALLOW returns 503 and causes zero downstream calls. The permission use is consumed after the decision audit.
9. **One enforcement service for HTTP and MCP.** No second policy implementation.
10. **Secrets are an interface, not an env-var convention.** `env`/`file`/`http` providers keep the production integration replaceable without rewriting startup logic; production refuses `env`.
11. **Database-backed shared rate limiting in production.** The in-memory limiter remains for development and single-process tests.
12. **Administrator audit is a separate chain.** Keeping it separate from the enforcement chain avoids changing enforcement event counts and keeps the two concerns independently verifiable.
13. **Supervision is a pre-execution gate, not a second policy engine.** It runs inside `EnforcementService` after the signed permission and Cedar policy allow, so it can only narrow an action, never widen one.
14. **Approvals bind to action content, not to the idempotency key.** A retry after approval may use a fresh key; the stored request hash is what prevents approving a different message. The approval is consumed atomically before the side effect.
15. **Supervision is opt-in per task.** Existing permissions continue to work unchanged; `REQUIRE_SUPERVISED_TASK=true` is the explicit fail-closed switch for deployments that require a record.
16. **Approval summaries are separate from the audit chain.** The human reviewer needs the proposed content; the hash-chained audit keeps only the input hash and metadata.
17. **The console is a static page over the existing admin API, not a second backend.** It holds no credential and cannot decide anything itself; every read/decision is the same authenticated route an operator would call with curl.
18. **Expiry is evaluated on read and by retention.** The read path makes the queue authoritative without a scheduler; retention still runs so expired/decided rows do not accumulate.
19. **Retention purges decisions, never live work or audit.** Only `rejected`/`expired`/`consumed` approvals older than the retention window are deleted; pending approvals and audit events are preserved.

---

## 5. Known vulnerabilities and limitations

The authoritative, per-limitation classification is in `REMEDIATION_PLAN.md` §2.
This section is the narrative risk summary.

### Credential and identity

1. **Bearer mode remains replayable and is still a development default.** Production forces signed requests, but migration to signed requests is an operator responsibility for non-production deployments.
2. **Credential expiry is enforced in production and defaults on globally**, but an operator can still issue a credential with a long TTL up to 365 days.
3. **Tenant isolation is enforced by application checks and, in the store paths that pin a tenant, PostgreSQL RLS.** The policies are validated on PGlite with a non-superuser role and on real server PostgreSQL in CI (`gateway_app` is not a superuser, `NOBYPASSRLS`, and a pinned tenant cannot read or write another tenant's rows).
4. **The bootstrap administrator can mint unlimited credentials until it is removed.** Production caps its lifetime at 1 hour; `bootstrap:remove` revokes it, but running that tool and clearing `ADMIN_BOOTSTRAP_TOKEN` remain operator actions.
5. **IP allow-listing is optional.** Empty lists mean no restriction. IPv4 and IPv6 exact/CIDR matching is implemented.
6. **Revocation is checked at authorization time and re-checked immediately before the side effect.** A request already dispatched to the provider when revocation lands cannot be cancelled; there is no in-flight cancellation.
7. **Pepper rotation requires an operator window.** Old hashes rehash only on successful authentication; unused credentials retain the old pepper until they are used or expire.
8. **The agent auth-failure limiter blocks the whole source address, not a single credential.** Behind a shared NAT, an attacker can temporarily deny service to legitimate peers from the same address. This is a deliberate trade-off to stop unbounded audit writes; tune `AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` for the deployment.

### Issuer and secrets

9. **Issuer private key protection is deployment-dependent.** The remote-signer interface exists, but no real HSM/KMS was integrated or tested here. A stolen software key can mint arbitrary permissions until revoked.
10. **No concrete secrets-manager vendor is integration-tested.** The `http` provider contract is tested against a local broker (`scripts/validate-infra.ts secrets`: retrieval, absent secret, wrong token, full load, revocation failing closed); a specific vendor's rotation/failure behavior is not verified. Bearer-carrying service URLs require HTTPS or a loopback/private host.
11. **The optional issuer service serves plain HTTP with an in-process limiter.** Put it on a private network behind TLS termination, or extend it with the gateway TLS listener.
12. **TLS/mTLS was tested with generated certificates, not a real CA or proxy.** `scripts/validate-infra.ts mtls` proves a trusted client certificate is accepted and both "no certificate" and "other CA" are rejected on the real listener; the proxy path is checked end to end only when `PROXY_URL` is set. Production can instead trust proxy termination from a configured CIDR list, which is a configuration assertion, not proof the proxy is correct.

### Enforcement and audit

13. **Provider reconciliation depends on the provider honoring the idempotency key and exposing lookup.** The Gmail mock does; a real provider must be integrated and tested.
14. **Cross-store atomicity is not a distributed transaction.** The decision audit and permission-use consumption are ordered correctly, but a crash between them can still require operator review.
15. **Approvals are task-scoped and admin-operated.** A task must opt in to approval. The `/console` page and `npm run approvals` CLI are admin-credential operator surfaces; there is no end-user login, delegated approver or per-user policy.
16. **Hash chaining is tamper-evident, not tamper-proof.** A database administrator can rewrite records and recompute the chain. External export detects this only if the customer stores the checkpoint outside the gateway operator's control.
17. **Email content is not stored in audit**, only a SHA-256 of exact request bytes plus metadata. This limits forensic reconstruction but reduces PII exposure. Approval summaries are the deliberate exception (see item 30).
18. **Export replay resistance is receiver-side.** Batches now carry `generated_at` and a nonce, but a receiver must still enforce the freshness window and persist seen nonces; the HMAC alone does not prevent replay.

### Coverage, platform and operations

19. **Egress control is a host firewall template, not gateway code.** An agent with its own Gmail credential can still send directly; coverage reports it as `UNPROTECTED`. `infra/egress/` provides a default-drop nftables policy for the agent host (gateway-only egress) with a dry-run/apply script; CI proves the rendered ruleset parses, but it has never filtered a real network here, and a CDN-fronted provider makes IP allowlisting coarse.
20. **Only `send_email` is registered.** The manifest, the HTTP/MCP reference adapters and the LangGraph-shaped SDK node all route through that one descriptor; no other MCP, LangGraph or HTTP tool is intercepted.
21. **The SDK is a reference client, not a published package.** It validates the decision shape, can verify the gateway's Ed25519 signature when configured, and fails closed; there is no cross-language conformance suite, and there is no HTTP middleware or reverse-proxy mode.
22. **LangGraph integration is shape-compatible only.** It is a `(state) => stateUpdate` function with no `@langchain/langgraph` dependency, so a real graph integration must be exercised in the customer's runtime.
23. **MCP is request/response JSON-RPC over HTTP plus the stdio bridge.** There is no Streamable HTTP/SSE transport, resources/prompts surface or full conformance suite.
24. **RLS is validated on server PostgreSQL in CI, not on a customer's cluster.** Policies are permissive when no tenant is pinned and superusers bypass them, so production must connect as a non-superuser role. The CI job asserts `superuser=off`, `rolbypassrls=false`, forced RLS on all seven tenant tables, and cross-tenant `UPDATE`/`DELETE` affecting zero rows (`evidence/infra-pg-ci.txt`); a customer's ownership, connection-pool and replica model still needs its own run.
25. **The 126-test suite runs on PGlite; the `pg` adapter is exercised separately.** Migrations, checksum verification, `NOBYPASSRLS` role behavior and RLS are covered by the CI `postgres-rls` job (11/11 checks), not by the test suite, and connection-pool behavior under concurrency is not load-tested.
26. **Operation and audit growth is only partially bounded.** Retention purges derived records; audit history grows by design.
27. **The benchmark covers only the CPU-bound path.** `npm run benchmark` measures Cedar evaluation, audit hashing, decision signing and permission verification; it does not measure PGlite, sockets, the provider or server PostgreSQL.
28. **No end-user accounts, self-service tenant dashboard or AI task parsing.** The operator console is admin-credential only. Cedar policy is startup-loaded with no authoring UI or hot reload.
29. **Supervision limits are opt-in.** A permission bound to a task with no supervision record is constrained only by the signed permission unless `REQUIRE_SUPERVISED_TASK=true`. An operator who forgets to create the record gets the weaker behavior.
30. **Approval summaries contain message content.** Recipients, subject and up to 2,000 body characters are stored in `approval_requests` for human review. Retention purges decided approvals after `APPROVAL_RETENTION_DAYS`, but live pending approvals still need the same access discipline as any PII store.
31. **Expiry is read-time plus retention, not a dedicated high-frequency sweeper.** A stale row becomes `expired` on the next list/get/decide or retention run; the status is never shown as pending after expiry, but there is no separate per-second scheduler.
32. **Supervision does not measure tokens, cost or model usage.** It counts gateway tool calls and operation outcomes only. No provider-side token or billing data is available.
33. **Duration limits use the database task creation time and the gateway clock.** A large clock skew between replicas could move the boundary; no clock-skew check is implemented.

---

## 6. Security claims

### Claimed and tested

- The registered `send_email` path evaluates a real Cedar policy before execution; deny-by-default.
- Gateway decisions can be signed with Ed25519 and the reference SDK verifies them when configured.
- Every enforcement response carries an explicit non-retryable `retry` directive; an ambiguous outcome requires reconciliation.
- Request/decision metrics and W3C trace correlation are exposed through scoped endpoints.
- A `draft_only` signed permission cannot execute through that path; the Gmail mock sees zero authorized sends.
- Signed permission payloads are verified on every use; tampering, unknown keys, expiry, revocation, binding and usage limits are enforced.
- Issuer key retirement preserves legitimate unexpired permissions; revocation rejects them immediately; concurrent rotation is consistent.
- Agent credentials are scoped, expirable, revocable and bound to an agent identity; cross-agent use is rejected.
- Ed25519 request signatures reject tampering, stale timestamps and replay.
- Administrator credentials are scoped and tenant-confined; unauthorized access and missing scopes are rejected; repeated failures are rate limited and logged without token material.
- Administrator mutations are recorded in a separate tamper-evident chain that detects modification.
- An `Idempotency-Key` prevents a second gateway-side send and rejects reuse with different content.
- The downstream credential is held by the gateway and rejected when absent.
- Audit unavailability prevents execution on the ALLOW path.
- Audit modifications/deletions are detected by chain verification; external export signs checkpointed batches.
- HTTP and MCP tool calls share the same enforcement service.
- Coverage reporting labels the independent-credential path as `UNPROTECTED`.
- The production profile refuses to start when a mandated control is disabled.
- An ambiguous provider outcome can be reconciled by idempotency-key lookup without re-sending.
- Retained nonces/buckets/operations are purged without deleting audit history.
- The gateway can terminate TLS and require a trusted client certificate.
- Bearer-carrying outbound calls refuse redirects, so the credential cannot be forwarded to a redirect target.
- HSTS is sent only over real TLS, and forwarded TLS claims are trusted only from configured proxy ranges.
- Exported audit batches carry a timestamp and nonce for receiver-side replay rejection.
- A replayed `Idempotency-Key` produces an explicit `IDEMPOTENT_REPLAY` audit event.
- Repeated agent authentication failures are rate limited before they can write unbounded audit rows.
- A credential revoked during a request is refused before the side effect.
- A privileged tool for revoking the bootstrap administrator exists and is tested at the credential layer.
- PostgreSQL row-level security policies confine a non-superuser role pinned to one tenant.

### Not claimed

- Universal interception of every agent action.
- Blocking agents that hold their own downstream credentials.
- Bypass detection or egress enforcement.
- Tamper-proof audit or operationally validated customer-controlled audit export.
- Complete provider-side exactly-once delivery on a real provider.
- HSM-backed issuer keys in this environment, automated zero-downtime pepper rotation, or multi-node rate limiting validated on real PostgreSQL.
- Real CA/proxy mTLS validation.
- Production readiness, high availability or multi-region durability.
- Cedar policy enforcement is tested for `send_email`, but there is no policy authoring UI, hot reload or multi-tool policy set; there is still no end-user admin UI.
- End-user login, a self-service approval dashboard, delegated approvers or objective inference.
- RLS validated against a customer's own PostgreSQL ownership, connection-pool and replica model, or complete RLS coverage of every table and query path (the policies themselves are validated on server PostgreSQL in CI).

---

## 7. Remaining work

### Near term (security hardening)

- Exercise the `pg` adapter, database rate limiter, RLS policies and migrations against a real PostgreSQL server with a non-superuser application role.
- Integrate one concrete secrets manager and one real HSM/KMS signer, with rotation and failure tests.
- Validate TLS/mTLS and trusted-proxy termination behind the actual proxy/CA used in deployment.
- Integrate a real provider lookup for reconciliation.
- Run `bootstrap:remove` in staging and clear `ADMIN_BOOTSTRAP_TOKEN` after named administrators exist.
- Add receiver-side nonce storage for audit-export replay rejection in customer deployments.
- Extend the microbenchmark to end-to-end HTTP and server PostgreSQL under a documented load.

### Later — Observability

- Broader dashboard: live enforcement, agents, credentials, keys, audit history. The Phase 9 `/console` covers supervised tasks and approvals only; Phase 10 adds metrics and trace correlation but no UI.

### Phase 6+ — Expansion

- Additional tools (`database_write`, `payment_refund`, more MCP integrations); each needs a manifest descriptor, a dispatcher and a reference adapter test.
- HTTP middleware/reverse-proxy mode and a published SDK package with cross-language conformance tests.
- A real `@langchain/langgraph` example that exercises the node shape in an actual graph runtime.
- End-user/approver accounts, a self-service approval UI and delegated approvers; objective inference; policy authoring UI and hot reload.

---

## 8. How to reproduce locally

```powershell
cd C:\Users\Ascc\ai-enforcement-gateway
npm.cmd install
npm.cmd run typecheck
npm.cmd test

# Development identity + issuer key + demo evidence
npm.cmd run identity:init
npm.cmd run issuer:init
npm.cmd run demo
```

Inspect generated evidence:

- `evidence/phase3-evidence.json`
- `evidence/test-run.txt`
- `evidence/phase4-run.txt`
- `evidence/phase5-run.txt`
- `evidence/typecheck.txt`

Manual run instructions are in `README.md`; the security model and migration path are in `SECURITY_ARCHITECTURE.md`; the limitation register is in `REMEDIATION_PLAN.md`.

---

## 9. Production readiness statement

**Not production ready.** Phase 4 closes the configuration, tenant-isolation,
audit-chain, rotation, rate-limiting, reconciliation, TLS and migration gaps that
Phase 3 left open. Phase 5 closes the remaining code-side gaps found in review:
redirect-based credential leakage, untrusted forwarded-TLS headers, export replay,
unaudited idempotent replays, unbounded authentication-failure audit writes,
revocation races, bootstrap removal and row-level security. Both phases are backed
by passing tests in this environment. Phase 6 adds a versioned tool manifest, a
shared authorization contract and a fail-closed reference SDK with HTTP, MCP and
LangGraph-shaped adapters; it does not change the production-readiness conclusion,
and the SDK now verifies signatures when configured. Phase 7 adds a stdio MCP bridge
and a one-command host installer so real MCP clients can reach the same decision
path. Phase 8 adds supervised tasks (objective, call/duration limits, repetition
detection) and single-use human approval gates for `send_email`. Phase 9 adds an
admin-credential operator console and CLI for those approvals, authoritative expiry
on read, and approval retention. Phase 10 replaces the hand-written rule with the
official Cedar engine, adds signed decisions, an explicit retry contract, scoped
metrics, trace correlation, an adversarial matrix and a benchmark. None of this
proves operation on real server
PostgreSQL (including RLS under the production role), a real HSM/KMS, a real
secrets manager, a real TLS proxy/CA, a real email provider, egress control, a real
AI-host connection, or customer-controlled audit storage. Those are
external-infrastructure validations, not code that can be finished on this machine.
Do not describe this build as production-ready.

---

## 10. Requested target architecture

This is the requested end state. It is recorded so the distance between the
current gateway and that target is explicit. Nothing in this section is claimed
as built unless the "current state" column says so, and it does not change the
production-readiness statement in §9.

| # | Workstream | Current state | Classification |
|---|---|---|---|
| 1 | **Universal enforcement architecture** — one interception and authorization layer for MCP, HTTP APIs and LangGraph tools | HTTP `/v1/tools/:tool` and MCP `tools/call` now resolve tools through one versioned manifest and one shared descriptor validator; `src/sdk/` adds a fail-closed HTTP client and a LangGraph-shaped node. There is still no HTTP proxy/middleware mode, no generic third-party adapter, and only `send_email` is registered. | PARTIAL — shared contract, manifest and reference HTTP/MCP/LangGraph adapters IMPLEMENTED AND TESTED; universal interception NOT IMPLEMENTED |
| 2 | **Real policy engine** — Cedar-based deterministic authorization, deny-by-default | The official `@cedar-policy/cedar-wasm` 4.15.0 engine evaluates `send_email.cedar` against `schema.cedar.json`; policy/schema are strict-validated at startup, preparsed for evaluation, content-hashed into `policy_version`, exposed through `GET /v1/admin/policy`, and exercised by simulation. | IMPLEMENTED AND TESTED; authoring UI/hot reload/distributed policy store NOT IMPLEMENTED |
| 3 | **Identity architecture** — agent, user, tenant, workload and delegated identity separation | Agent and admin credentials are scoped and tenant-bound; `org_id` is the tenant boundary. There is no user identity, workload identity (for example SPIFFE), or delegation/act-as chain. | PARTIAL — agent/admin/tenant IMPLEMENTED AND TESTED; user/workload/delegation NOT IMPLEMENTED |
| 4 | **Credential security** — secret isolation, rotation, revocation, least privilege | Peppered hashes, scopes, IP pinning, expiry, revocation, dual-pepper rotation, separate admin/agent secrets, final pre-execution re-check, redirect refusal. A real secrets-manager vendor and HSM/KMS remain external. | IMPLEMENTED AND TESTED for local controls; vendor/HSM integration BLOCKED BY MISSING INFRASTRUCTURE |
| 5 | **Execution safety** — timeouts, retries, idempotency, approval gates, bypass protection | Downstream timeouts, idempotency keys, operation ledger, ambiguity reconciliation, audit-before-execution, final revocation check, supervised-task limits, repetition detection, single-use approval gates and an explicit non-retryable `retry` directive with reconcile-first ambiguity handling. Egress/bypass enforcement remains external. | IMPLEMENTED AND TESTED for code-side controls; egress BLOCKED |
| 6 | **Audit integrity** — verifiable events, reliable persistence, external export | Per-org hash chains, separate admin chain, tamper detection, HMAC export with checkpoints, timestamp/nonce freshness, `ExportReplayGuard`, RLS. WORM storage and a customer-operated shared nonce store are external. | IMPLEMENTED AND TESTED locally; WORM/customer storage BLOCKED BY MISSING INFRASTRUCTURE |
| 7 | **Production deployment** — PostgreSQL verification, migrations, observability, backups and recovery | Checksummed transactional migrations, health/readiness endpoints, retention, TLS, RLS policies, scoped request/decision metrics (JSON + Prometheus), W3C trace correlation into audit, a validated server-PostgreSQL run and a `pg_dump`/`pg_restore` drill in CI, a container image built and booted in CI, and starter Prometheus alerts. No external collector, no point-in-time recovery proven against a provider, and no failover. | PARTIAL / BLOCKED BY MISSING INFRASTRUCTURE |
| 8 | **Security testing** — adversarial, cross-tenant, bypass and failure-injection tests | 126 tests cover cross-tenant admin/permission checks, malformed input, replay, audit-outage fail-closed, store outages, ambiguous provider outcomes, SDK/manifest fail-closed behavior, stdio-bridge behavior, supervision/approval, approval expiry/retention/console, real Cedar, signed decisions, retry rules, telemetry and a dedicated adversarial/bypass matrix with parser fuzzing. Continuous coverage-guided fuzzing and external pen-testing remain out of scope. | IMPLEMENTED AND TESTED for the in-repo matrix |
| 9 | **Integration SDK** — consistent registration of protected tools | `src/sdk/` provides a fail-closed `EnforcementClient` with optional Ed25519 decision verification, `defineProtectedTool`/`protectTool`, a LangGraph-shaped node and the shared manifest descriptor. It is not a published package and has no cross-language conformance suite. | PARTIAL — reference SDK IMPLEMENTED AND TESTED; publishable/cross-language SDK NOT IMPLEMENTED |
| 10 | **Deployment architecture** — SaaS and genuinely enforceable self-hosted models | A single self-hosted process is supported for development. There is no SaaS control plane, tenant provisioning service, or enforceable egress boundary; an agent holding its own provider credential can bypass the gateway. | NOT IMPLEMENTED / BLOCKED BY MISSING INFRASTRUCTURE |

### Suggested implementation order

1. **Policy and adapter contracts first.** Define the authorization request/response
   contract, a versioned tool manifest, and one adapter interface. Move the current
   HTTP and MCP paths onto it as the reference adapters before adding LangGraph.
   *Started in Phase 6: the manifest and HTTP/MCP lookup are wired through one
   descriptor, and a LangGraph-shaped node uses the same decision contract.*
2. **Real Cedar, not a lookalike.** Integrate the Cedar evaluator (for example the
   official `cedar-wasm` package), with deny-by-default policies, schema
   validation, policy versioning, a decision log and simulation tests. Do not
   ship a custom policy language under the Cedar name.
   *Done in Phase 10 for `send_email`: official `cedar-wasm`, strict schema
   validation, content-addressed version, decision-log fields and simulation tests.*
3. **SDK.** Provide a small client/server package: register a protected tool,
   declare its action and resource, call the enforcement API, and verify signed
   decisions. Include a test harness that proves an unregistered tool fails closed.
   *Phase 6 added the fail-closed client, wrapper and conformance tests; Phase 10
   added Ed25519 decision verification. Packaging and cross-language support remain.*
4. **Identity expansion.** Add user and workload principals, a delegation chain
   with explicit `act`/`may_act` semantics, and short-lived credential exchange.
5. **Operations.** Validate end-to-end load under concurrency, prove
   point-in-time recovery against a managed provider, and add failover.
   *Phase 10 added scoped metrics, trace correlation and a CPU-path benchmark;
   the CI jobs add a real server-PostgreSQL run, a `pg_dump`/`pg_restore` drill,
   a container smoke test and starter alert rules. External collectors, PITR and
   failover remain.*
6. **Adversarial testing.** Build a bypass matrix (direct provider call, MCP
   alias, HTTP smuggling, header spoofing, replay, cross-tenant ID substitution)
   and fuzz the request and policy parsers. *Phase 14 added hostile-body parser
   cases, a path/method/MCP bypass matrix and Cedar lookalike tests; continuous
   fuzzing, HTTP smuggling and direct-provider egress remain external.*
7. **Deployment.** Only claim a SaaS or enforced self-hosted model once egress is
   actually controlled and the control plane can provision tenants; until then
   the coverage report must keep labelling independent-credential paths
   `UNPROTECTED`.
