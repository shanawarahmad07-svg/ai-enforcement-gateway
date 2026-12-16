# Remediation Plan and Status — Phase 10

Last updated: 2026-12-11

This file tracks every known limitation, the action taken in Phases 4–10, the
status classification, and the evidence used to justify that status. Classifications:

- **IMPLEMENTED AND TESTED** — code exists and an automated test exercises it in
  this environment.
- **IMPLEMENTED BUT NOT FULLY VALIDATED** — code exists and has local coverage,
  but the production dependency was not available here.
- **BLOCKED BY MISSING INFRASTRUCTURE** — cannot be completed or certified
  without infrastructure this environment does not provide.
- **NOT IMPLEMENTED** — a real gap; not claimed.
- **NOT APPLICABLE** — intentionally out of scope or contrary to the design.

Environment: Windows, Node.js 26 (plus a Node 24 runtime for CI parity), PGlite
locally, no Docker, no local server PostgreSQL, no `psql`, no `openssl`, no real
HSM/KMS, no egress control, no external secrets manager, no customer-controlled
storage endpoint. GitHub Actions provides a server PostgreSQL matched to the
runner's `pg_dump` (versions in `evidence/infra-pg-setup-ci.txt`) and runs the
validation harness there.

---

## 1. Prioritized implementation order

Priority reflects impact on authorization, execution integrity and tenant
isolation, not dashboard value.

1. Production configuration profile that fails closed when a security control is
   disabled (signed auth, expiry, TLS, shared limiter, database, secrets source).
2. Tenant-scoped administrators and organization checks on every admin route.
3. Tamper-evident administrator audit chain with verify endpoint.
4. Dual-pepper credential rotation with rehash-on-authentication.
5. Shared database rate limiter and removal of single-process-only production
   defaults.
6. Versioned, checksummed, transactional migration runner.
7. Write-ahead ordering of decision audit vs permission consumption.
8. Provider reconciliation using idempotency-key lookup (never blind re-send).
9. TLS/mTLS listener and IPv6 CIDR matching.
10. Remote signer interface for HSM/KMS separation.
11. External audit export with HMAC and checkpoints.
12. Retention/purge for derived records.
13. Outbound redirect refusal, trusted-proxy CIDRs and HSTS.
14. Audited idempotent replays.
15. Agent authentication-failure rate limiting and final revocation re-check.
16. Bootstrap-removal tooling.
17. PostgreSQL row-level security as defense in depth.
18. Documentation, `.env.example`, and per-limitation evidence.

---

## 2. Status by limitation

| # | Limitation (from Phase 3) | Action | Status | Evidence |
|---|---|---|---|---|
| 1 | Bearer tokens are replayable | `AGENT_AUTH_REQUIRE_SIGNED` forced true in production; explicit false rejected. Bearer remains a development default. | IMPLEMENTED AND TESTED | `phase4.hardening.test.ts` production profile test; existing signed-request/replay tests. |
| 2 | Credential expiry is optional | `REQUIRE_CREDENTIAL_EXPIRY` defaults true and cannot be disabled in production; omitted TTL applies `DEFAULT_CREDENTIAL_TTL_SECONDS` (90 days) and the TTL must be positive and ≤365 days. | IMPLEMENTED AND TESTED | Production profile test; tenant-admin test asserts a credential issued without a TTL has `expires_at`. |
| 3 | Credential issuance is not tenant-scoped | `admin_credentials.org_id`; tenant admins are resolved from the credential and confined on audit, permissions, operations, agents and credential routes. Global-only routes reject tenant admins. | IMPLEMENTED AND TESTED | Migration `004`; tenant-scoped admin test asserts own-org access, cross-org 403, `GLOBAL_ADMIN_REQUIRED` and mutation 403. |
| 4 | Bootstrap admin can mint credentials until removed | Production caps bootstrap lifetime at 1 hour by default and rejects >1 hour. `npm run bootstrap:remove` revokes every active bootstrap credential and fails loudly if none existed. Running the tool and clearing `ADMIN_BOOTSTRAP_TOKEN` remain operator actions. | Expiry and revocation IMPLEMENTED AND TESTED; removal runbook tool IMPLEMENTED AND TESTED at the credential layer | Production profile test rejects 7200s; bootstrap-revocation test. |
| 5 | IP allow-list had no IPv6 CIDR | IPv6 exact and CIDR matching implemented, including `::/0`, `/64`, embedded IPv4 handling. | IMPLEMENTED AND TESTED | IPv6 test in `phase4.hardening.test.ts`. |
| 6 | Revocation is checked only at authorization time | `isCredentialActive` re-checks credential/agent state immediately before the side effect; a revoke during the request fails closed with `CREDENTIAL_REVOKED_DURING_REQUEST` and an execution-failure audit event. Already-dispatched provider calls still cannot be cancelled. | Final re-check IMPLEMENTED AND TESTED; in-flight cancellation NOT IMPLEMENTED | Mid-request revocation test; code review of `enforcement/service.ts`. |
| 7 | Admin actions are not hash-chained | Separate `admin_audit_events` / `admin_audit_chain_head` per organization or `global`; mutations append ATTEMPT and outcome; verify endpoint. | IMPLEMENTED AND TESTED | Migration `004`; tamper-evident chain unit test; gateway audit-chain test. |
| 8 | Rate limiting is single-node | `DatabaseRateLimiter` with atomic PostgreSQL upsert; production forces `RATE_LIMIT_BACKEND=database`. | IMPLEMENTED AND TESTED on PGlite; IMPLEMENTED BUT NOT FULLY VALIDATED on real PostgreSQL | Shared-window test; production profile test. |
| 9 | Issuer private key is deployment-dependent (no HSM/KMS) | `PermissionSigner` interface and `HttpPermissionSigner`; issuer process can delegate signing to a remote broker without key material. `infra/signer-http` is a real file-backed Ed25519 signer; its PKCS#11 backend is unvalidated. Real HSM/KMS remains external. | Remote interface IMPLEMENTED AND TESTED (`validate-infra.ts signer`); HSM/KMS BLOCKED BY MISSING INFRASTRUCTURE | `evidence/infra-signer.txt` verifies the signature, tamper rejection and bearer rejection; no HSM claim. |
| 10 | No external secrets manager integration test | `HttpSecretsProvider` contract tested against a local HTTP secrets broker, including bearer auth, optional 404 secrets and revocation failing closed. `infra/secrets-broker` also has Vault KV v2 and Infisical backends. No vendor run. | Provider contract and transport rule IMPLEMENTED AND TESTED; specific vendor BLOCKED BY MISSING INFRASTRUCTURE | `evidence/infra-secrets.txt`; HTTP secrets-provider test; cleartext-transport test. |
| 11 | No automatic pepper rotation | Dual pepper (`CREDENTIAL_PEPPER_PREVIOUS`); credentials verify with the old pepper and rehash to the new one on success. Operators remove the old pepper after the rehash window. | IMPLEMENTED AND TESTED | Agent and admin rotating-pepper tests. |
| 12 | No TLS/mTLS in the gateway | HTTPS listener with certificate/key, optional CA and `MTLS_REQUIRED` rejecting untrusted/missing client certificates. Forwarded TLS is trusted only from `TRUSTED_PROXY_CIDRS`; direct connections that bypass the proxy are rejected; HSTS is emitted only over real TLS. | IMPLEMENTED AND TESTED with generated certificates (`validate-infra.ts mtls`); real CA/proxy integration BLOCKED BY MISSING INFRASTRUCTURE | `evidence/infra-mtls.txt` (trusted accepted, missing and rogue rejected); `isSecureRequest` test; production proxy-CIDR test. |
| 13 | No provider reconciliation | Gateway sends an operation id as the provider idempotency key; reconciliation queries the provider by that key and never re-sends. | IMPLEMENTED AND TESTED against the mock provider | Reconciliation test with `accept_then_error` proves one stored message after reconcile. |
| 14 | Permission use is consumed before the decision audit | Reordered: decision audit is written first, then the use is consumed; consumption failure appends an execution-failure event. Cross-store atomicity is still not a distributed transaction. | IMPLEMENTED AND TESTED for ordering; IMPLEMENTED BUT NOT FULLY VALIDATED for crash atomicity | Existing usage-limit and fail-closed tests; code review of `enforcement/service.ts`. |
| 15 | No Cedar, policy versioning or simulation | Phase 10 embeds the official Cedar engine, validates the policy/schema at startup, content-addresses the policy version, records it in every decision audit event, exposes it to `policy:read`, and provides simulation. | IMPLEMENTED AND TESTED; policy authoring/hot reload NOT IMPLEMENTED | `phase10.cedar.test.ts`. |
| 16 | Hash chains are tamper-evident, not tamper-proof | External audit export writes checkpointed batches with HMAC to a customer endpoint; a rewritten local chain will not match the external checkpoint. Batches also carry `generated_at` and a nonce with a receiver-side freshness helper against replay; `infra/audit-receiver` enforces both and appends to a spool. | IMPLEMENTED AND TESTED against a local receiver; customer-side nonce storage and real storage BLOCKED BY MISSING INFRASTRUCTURE | Export test plus `evidence/infra-audit-export.txt` (HMAC, freshness, replay 409, tamper 401, checkpoint). |
| 17 | No external audit export | `AUDIT_EXPORT_URL` / `AUDIT_EXPORT_SECRET`, admin `POST /v1/admin/audit/export`, checkpoint state. | IMPLEMENTED AND TESTED against a local receiver | Same export test. |
| 18 | Email content is not stored in audit | Intentional PII minimization; only the exact request hash and metadata are stored. | NOT APPLICABLE (by design) | Documented. |
| 19 | Idempotent replays and admin mutations are not separately audited | Admin mutations are in the admin chain. An idempotent replay now appends an `IDEMPOTENT_REPLAY` event with the stored operation id/status and returns `replay_event_id`, without re-executing or contacting the provider. | IMPLEMENTED AND TESTED | Admin chain test; replay-audit test. |
| 20 | No egress control or bypass detection | An agent with its own provider credential can still bypass the gateway. | BLOCKED BY MISSING INFRASTRUCTURE | Stated in coverage and claims. |
| 21 | Only `send_email` is registered | No additional tools were added. | NOT IMPLEMENTED | Stated. |
| 22 | MCP is HTTP JSON-RPC only | A stdio relay bridge (`src/mcp/stdioBridge.ts`, `src/mcp/stdio.ts`) plus a one-command host installer forwards to `POST /v1/mcp` with no local policy and fails closed. No Streamable HTTP/SSE, resources or prompts. | Stdio bridge IMPLEMENTED AND TESTED; Streamable HTTP/SSE/resources/prompts NOT IMPLEMENTED | `phase7.mcpStdio.test.ts`; `evidence/phase7-e2e.txt`. |
| 23 | No PostgreSQL row-level security | Migration `005_tenant_rls.sql` enables and forces tenant policies on `permission_records`, `operations`, `audit_events`, `audit_chain_head`, `agents`, `approval_requests` and `supervised_tasks`; `withTenant()` pins `aeg.tenant_id` with `SET LOCAL` in the tenant-scoped store paths. Policies are permissive only when no tenant is pinned, so migrations and global maintenance still work. | IMPLEMENTED AND TESTED on PGlite with a non-superuser role and on server PostgreSQL in CI (`evidence/infra-pg-ci.txt`: 7 tables forced, 7 policies, cross-tenant writes 0 rows) | RLS test proves cross-org reads are filtered and cross-org writes are rejected. |
| 24 | PGlite is single-node; `pg` adapter untested | The `pg` driver is implemented. `scripts/validate-infra.ts pg` creates a `gateway_owner` and a `NOBYPASSRLS` `gateway_app` role, runs every migration through the adapter and asserts tenant isolation; `.github/workflows/ci.yml` starts a `postgres:<major>` container matching the runner's `pg_dump` and runs it against that. | IMPLEMENTED AND TESTED on server PostgreSQL in GitHub Actions — 11/11 checks passed, evidence committed as `evidence/infra-pg-ci.txt` (versions in `evidence/infra-pg-setup-ci.txt`) | `scripts/validate-infra.ts`, `evidence/infra-pg-ci.txt`, `evidence/infra-pg-setup-ci.txt`. |
| 25 | No schema-version table or transactional migrations | `schema_migrations` with SHA-256 checksums; each migration and its checksum row run in one transaction; modified applied files abort startup. | IMPLEMENTED AND TESTED | Migration-drift test. |
| 26 | Operation ledger growth is unbounded | Retention service and scheduled runner. Purges expired nonces, expired buckets and old `EXECUTED`/`FAILED` operations; `PENDING`/`UNKNOWN` operations are kept for reconciliation. Never deletes audit events or admin audit events. | IMPLEMENTED AND TESTED | Retention test. |
| 27 | No performance benchmark | `npm run benchmark` measures the CPU-bound enforcement path (Cedar evaluation, audit hashing, decision signing, permission verification) over a documented workload and writes `evidence/benchmark.json` and `evidence/benchmark.txt`. It explicitly excludes PGlite, sockets and the provider. | IMPLEMENTED AND TESTED as a reproducible microbenchmark; end-to-end load against server PostgreSQL NOT MEASURED (infrastructure) | `evidence/benchmark.txt`. |
| 28 | No dashboard/approvals UI | A tenant-scoped admin API plus a Phase 9 admin-credential operator console (`/console`) and CLI. There is no end-user login or self-service dashboard. | Approval API/console IMPLEMENTED AND TESTED (`phase9.console.test.ts`); end-user accounts/self-service UI NOT IMPLEMENTED | `phase8.supervision.test.ts`, `phase9.console.test.ts`. |
| 29 | Bearer-carrying outbound calls could follow redirects | Gmail send/lookup, HTTP secrets broker, remote signer and audit export use `redirect: 'error'`, so a 3xx cannot hand the credential to another origin. | IMPLEMENTED AND TESTED | Redirect-refusal test asserts the redirect target receives zero requests. |
| 30 | Forwarded TLS headers were unconditionally trusted | `TRUSTED_PROXY_CIDRS` gates `X-Forwarded-Proto`; production requires the list when proxy termination is enabled; direct non-proxy connections receive `UNTRUSTED_PROXY`; HSTS is emitted only over real TLS. IP pinning and per-IP limits use the rightmost non-proxy `X-Forwarded-For` address when a trusted proxy is in front. | IMPLEMENTED AND TESTED | `isSecureRequest` matrix; `clientIp` spoof-resistance cases; production proxy-CIDR validation test. |
| 31 | Authentication failures could write unbounded audit rows | `AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` is checked before authentication per source address; exceeding it returns 429 `AUTH_RATE_LIMITED` without an auth-failure audit row. | IMPLEMENTED AND TESTED (in-memory and shared limiter interface) | Auth-failure limiter test; limiter implementation test. |
| 32 | Exported signed batches were replayable indefinitely | Batches carry `generated_at` and a unique nonce; `auditExportIsFresh` rejects stale and future-dated batches; `ExportReplayGuard` provides a bounded in-process nonce store; headers mirror both fields. | IMPLEMENTED AND TESTED (sender, freshness, in-process guard); shared multi-replica receiver store NOT IMPLEMENTED | Export replay test exercises freshness, duplicate rejection and nonce uniqueness. |
| 33 | No first-class bootstrap removal | `scripts/remove-bootstrap.ts` (`npm run bootstrap:remove`) lists and revokes active bootstrap credentials, fails if none are found, and prints the env cleanup step. | IMPLEMENTED AND TESTED at the credential layer; staged run BLOCKED BY MISSING INFRASTRUCTURE | Bootstrap-revocation test; script review. |
| 34 | No final revocation check before the side effect | `EnforcementService.isCredentialActive` hook re-checks credential expiry/revocation and agent state immediately before execution and fails closed. | IMPLEMENTED AND TESTED | Mid-request revocation test; enforcement-service code path. |
| 35 | Replayed operations were invisible in the audit chain | Replays append `IDEMPOTENT_REPLAY` with operation id/status and return `replay_event_id`. | IMPLEMENTED AND TESTED | Replay-audit test. |
| 36 | No defense-in-depth tenant boundary at the database | RLS policies + `withTenant()` as described in row 23. | IMPLEMENTED BUT NOT FULLY VALIDATED on real PostgreSQL | RLS test on a non-superuser role. |
| 37 | No task-level supervision or human approval gate | `supervised_tasks` records the objective, agent, optional call/duration limits, repetition threshold and approval actions; `approval_requests` stores durable, single-use, tenant-scoped approvals matched by action hash. Enforced inside `EnforcementService` before execution. | IMPLEMENTED AND TESTED on PGlite | `phase8.supervision.test.ts`. |
| 38 | Approval summaries contain message content | Recipients, subject and a bounded 2,000-character body preview are stored for human review, separate from the hash-only audit chain. Decided approvals are purged after `APPROVAL_RETENTION_DAYS`. | IMPLEMENTED AND TESTED | `phase9.operations.test.ts`; documented trade-off. |
| 39 | Approval expiry and stale-row accumulation | `expireStale` transitions pending/approved rows past expiry to `expired` before list/get/decide; retention also expires stale rows, so the queue is authoritative without a scheduler. | IMPLEMENTED AND TESTED | `phase9.operations.test.ts`. |
| 40 | No operator surface for approvals | `/console` serves a nonce-CSP static page with no embedded credential; `npm run approvals` provides the CLI. Both call the authenticated admin API. | IMPLEMENTED AND TESTED (HTTP/CSP); browser UX not automated | `phase9.console.test.ts`. |
| 41 | Policy decisions were a hand-written rule, not Cedar | `src/policy/cedar.ts` embeds the official `@cedar-policy/cedar-wasm@4.15.0` engine. `send_email.cedar` and `schema.cedar.json` are parsed and validated (`strict`) at startup; policies and schema are preparsed for evaluation. Deny-by-default is Cedar's semantics; unknown permission values are denied. The content hash forms `policy_version` on every audit event; `GET /v1/admin/policy` exposes the active policy to holders of `policy:read`. Simulation is real Cedar evaluation over a case set. | IMPLEMENTED AND TESTED | `phase10.cedar.test.ts`. Policy authoring UI and hot reload NOT IMPLEMENTED (startup-loaded files only). |
| 42 | Enforcement decisions were not cryptographically attributable | Every HTTP/MCP enforcement response can be signed with a dedicated Ed25519 key (`DECISION_SIGNING_KEY_PATH` / `_PEM`); the signature covers all response fields plus `decision_signed_at`; `GET /v1/gateway/decision-key` publishes the key id and public key. The reference SDK verifies when `decisionPublicKey` is configured and fails closed on a missing, invalid or unexpected-key signature. Production refuses to start without a decision key. | IMPLEMENTED AND TESTED | `phase11.signedDecisions.test.ts`. |
| 43 | No explicit contract against blind retries | Every enforcement response carries `retry { allowed, reconcile_required, reason }`. A definitive ALLOW is `ALREADY_EXECUTED`; an ambiguous provider outcome is `OUTCOME_UNKNOWN` with `reconcile_required: true`; a provider rejection is `PROVIDER_REJECTED`; nothing is retryable without provider reconciliation. The SDK normalizes an ambiguous ALLOW to a fail-closed, reconcile-required BLOCK. | IMPLEMENTED AND TESTED | `phase12.retry.test.ts`. |
| 44 | No metrics or request tracing | In-process counters (requests by status class, decisions by reason code, latency sum/count/max) at authenticated `GET /v1/admin/metrics` (JSON) and `/v1/admin/metrics/prometheus` (`metrics:read`). W3C `traceparent` is validated/continued, echoed, and recorded as `trace_id` in enforcement audit details. | IMPLEMENTED AND TESTED | `phase13.telemetry.test.ts`. Trace export to an external collector NOT IMPLEMENTED (the header is the integration point). |

---

## 3. Production configuration profile

`APP_ENV=production` refuses to start unless all of the following hold:

- `AGENT_AUTH_REQUIRE_SIGNED=true` (explicit false is rejected);
- `REQUIRE_CREDENTIAL_EXPIRY=true` (explicit false is rejected);
- `DATABASE_URL` is set (no embedded PGlite);
- `SECRETS_PROVIDER` is `file` or `http` (not `env`);
- TLS is configured (`TLS_CERT_PATH` + `TLS_KEY_PATH`) or
  `TRUST_PROXY_TLS_TERMINATION=true` with `TRUSTED_PROXY_CIDRS` and a
  loopback/private bind address;
- `RATE_LIMIT_BACKEND=database`;
- `AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE` is positive (0 would disable brute-force protection);
- the downstream `GMAIL_MOCK_URL` uses HTTPS unless it is loopback/private;
- `ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS <= 3600` when a bootstrap token is set;
- `DECISION_SIGNING_KEY_PATH` or `DECISION_SIGNING_KEY_PEM` is set (but not both);
- `ADMIN_KEY` is absent.

These checks are asserted in the production-profile test. They are configuration
guards, not proof that the external infrastructure is correctly operated.

---

## 4. Residual risks that cannot be removed by code here

1. A database operator can rewrite both the enforcement and admin chains. The
   external export checkpoint detects this only if the customer stores it
   outside the gateway operator's control.
2. A stolen issuer key still mints permissions until revoked unless the real
   signer is an HSM/KMS with its own authorization and audit.
3. The gateway cannot stop an agent that holds its own downstream credential
   from calling the provider directly. Egress control requires network policy,
   a proxy, or provider-side allow-listing.
4. The `pg` adapter, multi-process rate limiting, and TLS termination have not
   been exercised against production PostgreSQL or a real proxy/CA here.
5. Revocation is re-checked immediately before the side effect, but an
   already-dispatched provider call is not cancelled.
6. The bootstrap administrator and any `admin_credentials:write` holder are
   effectively superusers by design. `bootstrap:remove` automates revocation but
   must still be run and the token cleared.
7. The optional issuer service serves plain HTTP and uses an in-process rate
   limiter. Bind it to loopback/private behind TLS termination or extend it with
   the gateway TLS listener. Its outbound HSM/KMS leg enforces HTTPS-or-private.
8. RLS is implemented but PGlite connects as a superuser, which bypasses it. The
   test creates a non-superuser role to prove the policies; production must run
   the application as a non-superuser role and must not rely on RLS for paths
   that do not pin a tenant.
9. Export replay defence needs customer-side storage of seen nonces; the sender
   only supplies a timestamp, nonce and freshness helper.

---

## 5. Verification commands

```powershell
npm.cmd run typecheck
npm.cmd test
npm.cmd run demo
```

Evidence files:

- `evidence/test-run.txt` — full suite (126 tests at the time of writing).
- `evidence/phase6-run.txt` — Phase 6 manifest/SDK suite only.
- `evidence/phase7-run.txt` — Phase 7 stdio bridge suite only.
- `evidence/phase7-e2e.txt` — grant → smoke → real stdio process.
- `evidence/phase8-run.txt` — Phase 8 supervision/approval suite only.
- `evidence/phase9-operations.txt` — Phase 9 approval expiry/retention suite only.
- `evidence/phase9-console.txt` — Phase 9 operator console suite only.
- `evidence/phase10-cedar.txt`, `phase11-signed.txt`, `phase12-retry.txt`, `phase13-telemetry.txt`, `phase14-adversarial.txt` — Phase 10 suites.
- `evidence/benchmark.txt` / `evidence/benchmark.json` - enforcement-path microbenchmark.
- `evidence/infra-pg.txt` - server-PostgreSQL/RLS harness result (SKIP here; run in CI or on the VM).
- `evidence/infra-secrets.txt`, `infra-signer.txt`, `infra-audit-export.txt` - sidecar contracts.
- `evidence/infra-mtls.txt` - real X.509 mTLS on the gateway listener.
- `evidence/infra-pki.txt` - the throwaway validation PKI was generated.
- `evidence/fuzz.txt` - 10,000 randomized parser iterations (seed 20261212, 0 failures).
- `evidence/phase4-run.txt` — Phase 4 hardening suite only.
- `evidence/phase4-rerun.txt` — Phase 4 suite re-run alone after one environment-induced PGlite hang in the combined run.
- `evidence/phase5-run.txt` — Phase 5 hardening suite only.
- `evidence/typecheck.txt` — type-check result.
- `evidence/phase3-evidence.json` — end-to-end demo output.

---

## 6. Requested target architecture backlog

The requested end state is larger than the current build. This table records each
requested workstream, its honest status, and what would have to exist before it
could move to IMPLEMENTED AND TESTED. The narrative and suggested order are in
`DEVELOPMENT_STATUS.md` §10; the design constraints are in
`SECURITY_ARCHITECTURE.md` §13.

| # | Requested workstream | Status now | Missing / next evidence |
|---|---|---|---|
| T1 | Universal interception layer for MCP, HTTP APIs and LangGraph tools | PARTIAL — one versioned manifest and descriptor validator for HTTP and MCP `send_email`; LangGraph-shaped SDK node; coverage registry exists | HTTP proxy/middleware mode, generic third-party adapters, additional registered tools. Unregistered-path fail-closed tests exist. |
| T2 | Cedar policy engine, deny-by-default | IMPLEMENTED AND TESTED — official `cedar-wasm` 4.15.0, file-loaded policy + schema, strict validation at startup, deny-by-default, simulation, content-addressed version, `GET /v1/admin/policy`, audit `policy_id`/`policy_version` | Policy authoring UI, hot reload and a distributed policy store are NOT IMPLEMENTED. |
| T3 | Agent/user/tenant/workload/delegated identity separation | PARTIAL — agent, admin and tenant separation implemented | User principal, workload identity, delegation/act chains, credential exchange, tests for each boundary. |
| T4 | Secret isolation, rotation, revocation, least privilege | IMPLEMENTED AND TESTED for local controls | Concrete secrets-manager adapter and HSM/KMS integration are BLOCKED BY MISSING INFRASTRUCTURE. |
| T5 | Timeouts, retries, idempotency, approval gates, bypass protection | IMPLEMENTED AND TESTED for retry/idempotency/approval controls — explicit `retry` directive, reconciliation-first ambiguity handling, SDK fail-closed normalization, idempotency, approval gates, call/duration limits, repetition detection | Egress/bypass enforcement remains BLOCKED. |
| T6 | Verifiable audit, reliable persistence, external export | IMPLEMENTED AND TESTED locally | WORM/customer-controlled storage, shared receiver nonce store, restore/verification drill (BLOCKED). |
| T7 | PostgreSQL verification, migrations, observability, backups, recovery | PARTIAL — migrations, health, retention, TLS, RLS, metrics and W3C trace correlation tested on PGlite; server PostgreSQL validated in CI (11/11 checks; versions in `evidence/infra-pg-setup-ci.txt`), `pg_dump`/`pg_restore` drill in CI reproduces schema, rows, checksums and policies (`evidence/infra-backup-ci.txt`; matching client/server major required), container image built and booted, Prometheus scrape and alert configs added | Point-in-time recovery and failover BLOCKED (no provider); external collector integration NOT IMPLEMENTED; customer-cluster validation outstanding. |
| T8 | Adversarial, cross-tenant, bypass and failure-injection tests | IMPLEMENTED AND TESTED — dedicated adversarial/bypass matrix including hostile-body parser fuzzing, path/method bypass, cross-agent/org/revoked/expired permissions, idempotency-key reuse, MCP method/tool bypass and Cedar lookalike/injection values | Continuous coverage-guided fuzzing and external penetration testing are NOT IMPLEMENTED. |
| T9 | Integration SDK for protected tools | PARTIAL — fail-closed `EnforcementClient` with Ed25519 decision verification, `defineProtectedTool`/`protectTool`, LangGraph-shaped node and conformance tests exist | Publishable package and cross-language conformance suite NOT IMPLEMENTED. |
| T10 | SaaS and genuinely enforceable self-hosted deployment models | NOT IMPLEMENTED / BLOCKED | Control plane, tenant provisioning, enforceable egress and credential custody. Direct provider calls remain possible until egress is controlled. |

Adding these to the backlog does not change any status above; in particular, the
build remains **not production ready**.
