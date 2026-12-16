# AI Enforcement Gateway - Phase 10

An enforcement gateway that sits between AI agents and downstream tools, evaluates a real Cedar policy, and records the decision before anything leaves the gateway.

**Phase 4 scope:** production hardening on top of Phases 1-3 - a fail-closed production profile, tenant-scoped administrators, a tamper-evident administrator audit chain, dual-pepper rotation, a shared database rate limiter, versioned migrations, provider reconciliation, TLS/mTLS, a remote signer interface, external audit export and retention.

**Phase 5 scope:** closing the remaining code-side gaps - outbound redirect refusal for every bearer-carrying call, HSTS plus trusted-proxy CIDR validation, audit-export freshness/nonce, audited idempotent replays, agent authentication-failure rate limiting, a final pre-execution revocation check, bootstrap-removal tooling and PostgreSQL row-level security as defense in depth.

**Phase 6 scope:** the first slice of the target architecture - one shared authorization contract, a versioned deny-by-default tool manifest, HTTP and MCP lookup through that manifest, and a fail-closed reference SDK with a protected-tool wrapper and a LangGraph-shaped node.

**Phase 7 scope:** make the gateway usable from real AI clients - a stdio MCP bridge for Claude Desktop, Cursor and OpenCode, a one-command config installer, a development permission helper and a setup smoke check. The bridge relays to the same gateway decision path; it adds no local policy and no allow fallback.

**Phase 8 scope:** supervision and human control - a supervised task records the user's original objective and optional limits (maximum tool calls, maximum duration, repetition threshold); a task can require a human to approve the exact proposed email before it executes. Approval requests are durable, tenant-scoped, audited and single-use. When no supervision record exists the gateway keeps the Phase 7 behavior unless `REQUIRE_SUPERVISED_TASK=true`.

**Phase 9 scope:** operator control and lifecycle hygiene - a self-contained browser console at `/console` for reviewing supervised tasks and approving/rejecting requests, a matching `npm run approvals` CLI, automatic expiry of stale pending/approved approvals, and retention purging of decided approval summaries. The console carries no credential and reuses the existing authenticated admin API.

**Phase 10 scope:** production trust and observability - real Cedar policy evaluation through the official `cedar-wasm` engine (policy and schema validated at startup, content-addressed policy version on every audit event, simulation, and a scoped policy endpoint); Ed25519-signed enforcement decisions that the reference SDK verifies and fails closed on; an explicit retry contract that never blind-retries an ambiguous send; scoped request/decision metrics with Prometheus exposition; W3C trace-context correlation into the audit chain; a dedicated adversarial/bypass test matrix; and a reproducible enforcement-path microbenchmark.

**Phase 10.1 scope:** an infrastructure validation harness (`infra/`, `scripts/validate-infra.ts`) that makes server PostgreSQL/RLS, the HTTP secrets broker, the remote signer, the audit-export receiver and mTLS executable and evidence-producing, plus randomized parser fuzzing and CI jobs. It adds no enforcement path and does not make the build production-ready.

The remaining requested end-state work (identity separation, packaging, egress/SaaS enforcement) is tracked honestly in `DEVELOPMENT_STATUS.md` §10 and `REMEDIATION_PLAN.md` §6. It is **not implemented yet**.

> **Not production ready.** Read `SECURITY_ARCHITECTURE.md`, `DEVELOPMENT_STATUS.md` and `REMEDIATION_PLAN.md` for the full risk register and the classification of every limitation. Claims in this README are limited to what the automated tests exercise.

> **Before you deploy.** A gateway is only an enforcement control if the agent
> cannot reach the provider directly. `infra/egress/` contains a default-drop
> nftables template for the agent host; apply it, or the coverage report is
> telling you the truth when it says `UNPROTECTED`. Security reports go through
> GitHub's private vulnerability reporting, described in `SECURITY.md`.

---

## What this build proves

1. A `draft_only` signed permission calling `send_email` receives `403 BLOCK` with reason `TASK_DRAFT_ONLY`.
2. The Gmail mock receives **zero authorized send requests** for that action.
3. A `send_allowed` signed permission executes exactly once through the gateway-held credential.
4. Replaying the same `Idempotency-Key` returns the stored result and does **not** send again.
5. Reusing an `Idempotency-Key` with different content is rejected with `409`.
6. Tampered permission payloads, unknown issuer keys, expired/revoked permissions, cross-org/cross-agent permissions and exhausted usage limits are rejected.
7. **Scoped agent credentials:** revocation, expiry, scopes and IP allow-listing are enforced on every request; a token for agent B cannot use agent A's permission.
8. **Signed requests:** Ed25519 signatures cover method, path, timestamp, nonce and body hash; stale timestamps, malformed signatures and replayed nonces are rejected.
9. **Issuer key lifecycle:** retiring a key keeps legitimate unexpired permissions valid; revoking a key rejects them immediately; concurrent rotation is consistent.
10. **Scoped administrator credentials:** no static `ADMIN_KEY`; missing scopes are rejected, repeated auth failures are rate limited and logged.
11. **No credential leakage:** tokens, the credential pepper and the downstream credential do not appear in listings, audit JSON or gateway logs.
12. A direct call to the Gmail mock without the gateway credential is rejected.
13. If audit storage is unavailable, an `ALLOW` decision cannot execute (fail closed).
14. Audit records are hash-chained per organization; modifying or deleting a record is detected.
15. The MCP `tools/call` path uses the same enforcement service, not a parallel policy implementation.
16. **Production profile:** startup refuses a configuration that disables signed auth, expiry, the database, TLS/trusted-proxy termination, the shared rate limiter or the short bootstrap window, or that sets `ADMIN_KEY`.
17. **Tenant-scoped administrators:** an admin bound to one organization cannot read or mutate another, and cannot use global-only routes.
18. **Administrator audit chain:** admin mutations are hash-chained separately and modification is detected.
19. **Pepper rotation:** credentials stored under the previous pepper authenticate and rehash to the new one.
20. **Shared rate limiting:** the database limiter enforces one window across replicas.
21. **Versioned migrations:** an edited applied migration aborts startup.
22. **Reconciliation:** an ambiguous provider result is resolved by idempotency-key lookup with no second send.
23. **TLS/mTLS:** the listener accepts a trusted client certificate and rejects a missing one when mTLS is required.
24. **External audit export:** HMAC-signed, checkpointed batches; re-export is idempotent.
25. **Retention:** derived records are purged; audit history is not.
26. **Outbound redirect refusal:** a provider/broker redirect cannot forward the gateway's bearer credential to another host.
27. **Trusted proxy and HSTS:** forwarded TLS claims are honoured only from `TRUSTED_PROXY_CIDRS`; HSTS is sent only over real TLS; direct bypass of the proxy is rejected; IP pinning and per-source rate limits use the forwarded client address rather than the proxy.
28. **Audit-export replay resistance:** batches carry a signed timestamp and nonce; the freshness helper and `ExportReplayGuard` reject stale copies and duplicates.
29. **Replay auditing:** an idempotent replay appends an `IDEMPOTENT_REPLAY` event without re-sending.
30. **Agent auth-failure limiting:** repeated bad credentials are rate limited before they can write unbounded audit rows.
31. **Revocation race:** a credential revoked during a request is re-checked and refused before the side effect.
32. **Bootstrap removal:** `bootstrap:remove` revokes the bootstrap administrator and refuses a silent no-op.
33. **Row-level security:** the RLS policies confine a pinned non-superuser role to its tenant (tested on PGlite).
34. **One tool manifest:** HTTP and MCP resolve tools through a versioned, deny-by-default manifest; an unregistered tool is blocked with `TOOL_NOT_REGISTERED`, and duplicate or invalid descriptors are rejected.
35. **One validator:** both adapters normalize to the same envelope and the manifest reuses the existing strict validator, so adding a tool does not create a second, weaker input path.
36. **Fail-closed SDK:** the reference client refuses plaintext non-loopback URLs and redirects, applies a timeout, and converts an unreachable gateway, non-JSON response or inconsistent `ALLOW` into `BLOCK`.
37. **Adapter equivalence:** HTTP and MCP return the same decision and reason code for the same manifest entry, and the LangGraph-shaped node uses the same decision contract.
38. **Stdio MCP bridge:** one process connects Claude Desktop, Cursor or OpenCode to `POST /v1/mcp`; tools, decisions and errors are relayed from the gateway, not reimplemented.
39. **Bridge fail-closed:** an unreachable gateway, timeout, non-JSON reply, non-2xx reply or mismatched response id becomes an `isError` tool result with a `BLOCK` decision; the agent token never appears in stdout.
40. **One-command setup:** `npm run mcp:setup` emits or installs a `mcpServers`/`mcp.servers` entry, preserves unrelated host settings and backs up the file it changes.
41. **Server-side defaults:** the bridge can inject the task id and permission id it was configured with; the model cannot mint either, and an explicit value supplied by the model still goes through gateway validation.
42. **Idempotent MCP retries:** the bridge derives the `Idempotency-Key` from the call content, so a retried MCP tool call replays the stored decision instead of sending twice.
43. **Supervised tasks:** an administrator records the objective, agent and limits for a task; the gateway enforces `max_tool_calls` and `max_duration_seconds` before it consumes a permission or executes.
44. **Repetition detection:** identical calls (same tool, task, permission and arguments) are counted together; once the task's threshold is reached, the next identical call is blocked with `REPETITION_LIMIT` without contacting the provider.
45. **Approval gate:** a task can require approval for `send_email`. The first call returns `REQUIRE_APPROVAL` with an `approval_id` and does not execute; a human approves or rejects it; only an approved, unexpired request can execute.
46. **Approvals are exact and single-use:** an approval matches the permission, task, tool and argument hash, is consumed atomically before the send, and cannot authorize a different message or a second send.
47. **Supervision is fail-closed on error:** if the supervision or approval store is unavailable, the call is refused rather than executed; if `REQUIRE_SUPERVISED_TASK=true`, a task with no record is refused.
48. **Operator console:** `GET /console` serves a self-contained page under a nonce-based Content-Security-Policy. It holds no credential; the operator enters an admin token into the tab, which is kept in `sessionStorage` and sent only to the same origin.
49. **Expiry is authoritative:** stale pending/approved approvals are marked `expired` before list/get/decide, so an expired request cannot be approved and cannot be mistaken for pending.
50. **Retention covers approvals:** decided approvals are purged after `APPROVAL_RETENTION_DAYS`; live pending approvals and the hash-chained audit history are never removed by that job.
51. **Real Cedar:** `send_allowed` is permitted by an actual Cedar policy evaluated by `@cedar-policy/cedar-wasm`; `draft_only` and unknown values are denied by default; invalid policies are rejected at startup.
52. **Policy provenance:** the policy version is a content hash, exposed behind `policy:read`, and recorded on every decision audit event.
53. **Signed decisions:** the gateway can sign every decision with Ed25519; the SDK verifies a configured key and fails closed on a missing, invalid or unexpected-key signature.
54. **No blind retry:** every response carries an explicit `retry` directive; an ambiguous provider outcome requires reconciliation, and an idempotent retry does not send twice.
55. **Observability:** scoped request/decision metrics are available as JSON and Prometheus text; a valid W3C `traceparent` is continued, echoed and stored in audit detail.
56. **Adversarial matrix:** hostile body parsing, path/method/MCP bypass attempts, cross-agent/org/revoked/expired permissions, idempotency reuse and Cedar lookalike values are exercised without a 5xx or a provider send.
57. **CPU-path benchmark:** `npm run benchmark` records a reproducible latency/throughput table for Cedar, hashing, signing and permission verification.
58. **Infrastructure harness:** `scripts/validate-infra.ts` exercises the `SECRETS_PROVIDER=http` contract, the remote signer, the audit-export receiver (HMAC, freshness, replay 409, tamper 401, checkpoint) and a real X.509 mTLS listener, each writing `evidence/infra-*.txt`; `scripts/fuzz-parsers.ts` randomized the request-path parsers for 10,000 iterations with zero failures.
59. **Server PostgreSQL validated:** the `pg` command created `gateway_owner` and `NOBYPASSRLS` `gateway_app` roles, ran all six migrations through the `pg` adapter, and asserted forced RLS with cross-tenant `UPDATE`/`DELETE` denial against a real server PostgreSQL in GitHub Actions - **11/11 checks passed** (PostgreSQL 18.7 server with matching client in the recorded run), recorded in `evidence/infra-pg-ci.txt` (server and client versions in `evidence/infra-pg-setup-ci.txt`).
60. **Backup and restore drill:** `scripts/pg-backup-drill.ts` migrates a fresh database, seeds it, dumps it with `pg_dump --format=custom`, restores into a second empty database with `pg_restore`, and compares migration checksums, the seeded row, table count, RLS flags and policy count. Runs in CI against a server PostgreSQL whose major matches the runner's `pg_dump`/`pg_restore` (PostgreSQL 18.7, 8/8 checks in the recorded run); PITR and off-site retention are not covered. A client/server major mismatch fails the restore (`pg_dump` 17+ writes `SET transaction_timeout = 0`, unknown to a 16 server); that failure mode is reproduced in `evidence/infra-backup-mismatch.txt`.
61. **Container image:** `Dockerfile` builds on Node 24 slim with production dependencies only, runs as uid 10001 and answers `/healthz`; CI builds the image, boots it and probes the endpoint on every push.

The evidence is generated by real HTTP servers and a real PostgreSQL engine, not by mocking the gateway's decision path.

---

## Architecture

```
Agent
  │  Scoped credential (bearer) OR Ed25519 request signature
  │  + task_id + signed permission_id + arguments + Idempotency-Key
  ▼
POST /v1/tools/send_email          POST /v1/mcp (JSON-RPC tools/call)
  │                                 │
  └──────────────┬──────────────────┘
                 ▼
      authenticate agent           (credential lookup, peppered-hash compare,
                 │                  expiry, revocation, scope, IP allow-list,
                 │                  optional Ed25519 signature + nonce replay check)
                 │
      validate request             (strict schema, CRLF/header-injection rejection, 64 KiB cap)
                 │
      resolve permission record    (trusted PostgreSQL store)
                 │
      resolve issuer key by kid    (active / retired / revoked, validity window)
                 │
      verify Ed25519 signature     (expiry, binding, actions)
                 │
      Cedar policy evaluation     (real cedar-wasm; deny by default)
                 │
      idempotency claim            (per-org key + request hash + operation ledger)
                 │
      consume permission use       (atomic `uses` increment, max_uses enforced)
                 │
      DECISION AUDIT ROW           (written before execution; failure ⇒ no execution)
                 │
      downstream execution         (only on ALLOW, using the gateway-held credential)
                 │
      EXECUTION AUDIT ROW          (EXECUTED / FAILED / UNKNOWN)

Gmail mock (separate process) ── rejects everything without the gateway credential
```

- **Language:** TypeScript executed directly by Node.js 24+ (no build step).
- **Database:** PostgreSQL. Locally and in tests this is PGlite, the embedded WASM build of PostgreSQL. Set `DATABASE_URL` to use server PostgreSQL.
- **Signed permissions:** Ed25519 signatures over a canonical JSON payload. The gateway trusts issuer public keys through a database-backed registry seeded from `PERMISSION_PUBLIC_KEYS_PATH` / `PERMISSION_PUBLIC_KEYS`.
- **Secrets:** `SECRETS_PROVIDER=env|file|http`. Development uses env; production can use a mounted secret volume or a secrets-manager sidecar.
- **No LLM in the enforcement path.** Enforcement continues if every AI provider is offline.
- **Cedar, not a custom rule.** The policy is a real Cedar policy (`src/policy/send_email.cedar`) over a Cedar schema, evaluated by `@cedar-policy/cedar-wasm` pinned at `4.15.0`. The deny-by-default rule remains: only a matching `permit` allows the action.
- **Signed decisions.** Every enforcement response can carry an Ed25519 signature over all response fields, and `GET /v1/gateway/decision-key` publishes the verification key. The reference SDK refuses an unsigned or invalid decision when a key is configured.
- **Observability.** `GET /v1/admin/metrics` and `/v1/admin/metrics/prometheus` (scope `metrics:read`) expose request and decision counters. A valid inbound W3C `traceparent` is continued and echoed, and its `trace_id` is stored in enforcement audit details.
- **MCP:** an HTTP JSON-RPC endpoint (`initialize`, `ping`, `tools/list`, `tools/call`) plus a stdio bridge (`src/mcp/stdio.ts`) that any MCP host can launch. The HTTP endpoint is plain request/response JSON-RPC, not the Streamable HTTP/SSE transport.

See `SECURITY_ARCHITECTURE.md` for the identity model, signing string, issuer-key runbook and remaining limitations.

---

## Quick start (Windows PowerShell)

```powershell
cd C:\Users\Ascc\ai-enforcement-gateway
npm.cmd install

Copy-Item .env.example .env

# Generate local secrets, a scoped development agent credential, and config/agents.json.
# The script generates CREDENTIAL_PEPPER on first run.
npm.cmd run identity:init

# Generate a local Ed25519 issuer keypair. The private key stays in .data/.
npm.cmd run issuer:init
```

`identity:init` writes:

- `CREDENTIAL_PEPPER`, `ADMIN_BOOTSTRAP_TOKEN`, `GMAIL_MOCK_TOKEN` and `DEV_AGENT_TOKEN` to `.env` (git-ignored);
- `config/agents.json` with a scoped development credential (git-ignored).

It prints the development agent token once. Do not commit `.env` or `config/agents.json`.

`issuer:init` writes:

- `.data/issuer/private.pem` — issuer private key. Never commit or ship this.
- `.data/issuer/key-id` — key id used by `permission:issue`.
- `config/public-keys.json` — the public key map seeded into the gateway's issuer-key registry.

Terminal 1:

```powershell
npm.cmd run gmail-mock
```

Terminal 2:

```powershell
npm.cmd run gateway
```

Both processes load `.env` automatically. The gateway prints `GATEWAY_LISTENING <port>`.

### 1. Issue and register a draft-only permission

```powershell
npm.cmd run permission:issue -- `
  --org org_demo `
  --agent agent_demo `
  --task task_draft_001 `
  --permission draft_only `
  --max-uses 5 `
  --expires-in 3600 `
  --out .data\permission-draft.json
```

Register it with the admin API. `ADMIN_BOOTSTRAP_TOKEN` must use the `adm_<uuid>_<secret>` format and is stored only as a hash:

```powershell
$admin = (Select-String -Path .env -Pattern '^ADMIN_BOOTSTRAP_TOKEN=').Line -replace '^ADMIN_BOOTSTRAP_TOKEN=',''
curl.exe -s -X POST http://127.0.0.1:4100/v1/admin/permissions `
  -H "Authorization: Bearer $admin" `
  -H "Content-Type: application/json" `
  --data-binary "@.data\permission-draft.json"
```

Capture the permission id:

```powershell
$draft = (Get-Content .data\permission-draft.json -Raw | ConvertFrom-Json).payload.permission_id
```

### 2. Try to send using the draft-only permission

Use the development agent token from `.env` (`DEV_AGENT_TOKEN`). Every send requires an `Idempotency-Key` header.

```powershell
$agent = (Select-String -Path .env -Pattern '^DEV_AGENT_TOKEN=').Line -replace '^DEV_AGENT_TOKEN=',''
curl.exe -s -X POST http://127.0.0.1:4100/v1/tools/send_email `
  -H "Authorization: Bearer $agent" `
  -H "Content-Type: application/json" `
  -H "Idempotency-Key: demo-block-001" `
  -d "{\"task_id\":\"task_draft_001\",\"permission_id\":\"$draft\",\"arguments\":{\"to\":\"customer@example.com\",\"subject\":\"Draft only\",\"body\":\"Do not send this.\"}}"
```

Expected:

```json
{
  "decision": "BLOCK",
  "authorized": false,
  "executed": false,
  "execution_status": "NOT_EXECUTED",
  "reason_code": "TASK_DRAFT_ONLY",
  "reason_human": "Task is draft-only: email sending is prohibited. The message was not transmitted.",
  "event_id": "...",
  "permission_id": "..."
}
```

Check the downstream mock — authorized sends must still be `0`:

```powershell
curl.exe -s http://127.0.0.1:4101/_stats
```

### 3. Allowed control

Issue and register a `send_allowed` permission for `task_send_001`, then call again with the new permission id and a new idempotency key. The response is `200` with `"execution_status": "EXECUTED"`, and `_stats` increments to `1`.

Repeating the same allowed request with the **same** idempotency key returns the stored response with `"idempotent_replay": true` and does not increment `_stats`.

### 4. Inspect the audit chain

```powershell
npm.cmd run audit:show -- --org org_demo
```

The command prints the verify report and the stored events. A non-zero exit code means the chain is broken.

---

## Use it from Claude Desktop, Cursor or OpenCode

The stdio bridge is the easiest integration: the AI client starts a local process, the process forwards JSON-RPC to the running gateway, and the gateway enforces the permission. The model sees one tool, `send_email`, and never sees the agent token or the Gmail credential.

### 1. Start the stack

```powershell
# Terminal 1
npm.cmd run gmail-mock

# Terminal 2
npm.cmd run gateway
```

### 2. Create a development permission (one command)

With `.env`, `config/agents.json` and the issuer key already created by the quick start:

```powershell
npm.cmd run mcp:grant
```

This signs a `send_allowed` permission for the development agent, registers it with the running gateway, and writes `.data/mcp/defaults.json` with the `task_id` and `permission_id`. Use `--max-uses 1`, `--expires-in 600`, `--permission draft_only` or `--task <id>` to change the grant. It is a local development helper, not a production issuer.

### 3. Install the MCP server entry

```powershell
# OpenCode (recommended if you are using OpenCode)
npm.cmd run mcp:setup -- --install opencode

# Claude Desktop (requires Claude Desktop to be installed)
npm.cmd run mcp:setup -- --install claude

# Cursor
npm.cmd run mcp:setup -- --install cursor

# Install into every client detected on this machine
npm.cmd run mcp:setup -- --install all

# Print the JSON without writing anything
npm.cmd run mcp:setup -- --print
```

The installer reads `DEV_AGENT_TOKEN` from `.env`, uses the permission defaults from step 2, preserves unrelated settings in the target config, and backs up the file it replaces. It targets:

| Client | Config file | Entry shape |
|---|---|---|
| OpenCode | `~/.config/opencode/opencode.json` | `mcp.servers.<name>` with `protocol: "legacy"` |
| Claude Desktop | `%APPDATA%\Claude\claude_desktop_config.json` (Windows) | `mcpServers.<name>` |
| Cursor | `~/.cursor/mcp.json` | `mcpServers.<name>` |

OpenCode reloads config automatically (use `/reload` if needed). Restart Claude Desktop or Cursor after installing.

### 4. Verify the path without an AI

```powershell
npm.cmd run mcp:smoke
```

It sends `initialize`, `tools/list` and one real `tools/call` through the same bridge code and prints the gateway decision. A successful run ends with `OK: the MCP bridge reached the gateway and the gateway executed the call.` If you use the Gmail mock, the message only exists in the mock. This check sends through the gateway, so do not run it against a live provider by accident.

### How the bridge stays honest

- It has no policy and no local executor. Every call is relayed to the gateway.
- It requires HTTPS unless the gateway is loopback, and refuses redirects.
- It forwards the agent token from the host environment; the token is not a tool argument and is never written to stdout.
- On any transport or response problem, `tools/call` returns `isError: true` with a `BLOCK` decision, so the model cannot treat a failure as a successful send.
- The `Idempotency-Key` is derived from the tool name and arguments, so a retried call replays rather than sending again. Set `AEG_MCP_IDEMPOTENCY_MODE=random` only if intentional duplicate sends are required.

The generated config contains the development agent token. It is written with mode `0600` where supported and must not be committed. For production, supply the token from a secret broker and keep the provider credential exclusively in the gateway.

---

## Credential and key administration

All admin routes require an administrator bearer token with the listed scope. See `SECURITY_ARCHITECTURE.md` for the full scope list.

| Operation | Endpoint | Scope |
|---|---|---|
| Create agent | `POST /v1/admin/agents` | `agents:write` |
| Issue agent credential | `POST /v1/admin/agents/:id/credentials` | `agents:write` |
| List agent credentials | `GET /v1/admin/agents/:id/credentials` | `agents:read` |
| Revoke agent credential | `POST /v1/admin/agents/:id/credentials/:credential_id/revoke` | `agents:write` |
| Disable agent | `POST /v1/admin/agents/:id/disable` | `agents:write` |
| Issue administrator credential | `POST /v1/admin/admin-credentials` | `admin_credentials:write` |
| Revoke administrator credential | `POST /v1/admin/admin-credentials/:credential_id/revoke` | `admin_credentials:write` |
| Register issuer key | `POST /v1/admin/issuer-keys` | `issuer_keys:write` |
| Retire issuer key | `POST /v1/admin/issuer-keys/:key_id/retire` | `issuer_keys:write` |
| Revoke issuer key | `POST /v1/admin/issuer-keys/:key_id/revoke` | `issuer_keys:write` |
| List issuer keys | `GET /v1/admin/issuer-keys` | `issuer_keys:read` |
| List admin audit | `GET /v1/admin/admin-audit?org_id=…` | `audit:read` |
| Verify admin audit | `GET /v1/admin/admin-audit/verify?org_id=…` | `audit:read` |
| Export audit batch | `POST /v1/admin/audit/export?org_id=…` | `audit:read` |
| Reconcile operation | `POST /v1/admin/operations/:id/reconcile?org_id=…` | `operations:write` |

A tenant-scoped administrator (`org_id` non-null) is confined to its own
organization and is denied global-only routes such as issuer-key management.

Issuing a credential returns the token **once**. The response contains a notice to store it in a secret manager. Listings never return the token or its hash.

Issue a signed-request credential:

```powershell
curl.exe -s -X POST http://127.0.0.1:4100/v1/admin/agents/agent_demo/credentials `
  -H "Authorization: Bearer $admin" `
  -H "Content-Type: application/json" `
  -d '{"scopes":["tools:send_email"],"expires_in_seconds":3600,"generate_signing_key":true}'
```

The response includes `credential_id`, `token`, `signing_public_key` and a one-time `signing_private_key`. Store the private key in the agent's secret store.

### Signed request example

```text
Authorization: AEG-Signature <credential_id>
X-AEG-Timestamp: <unix seconds>
X-AEG-Nonce: <16-128 chars of [A-Za-z0-9._:-]>
X-AEG-Signature: <base64url Ed25519 signature>
X-AEG-Algorithm: ed25519
```

Sign this UTF-8 string with the Ed25519 private key:

```
AEG-REQUEST-V1
POST
/v1/tools/send_email
<timestamp>
<nonce>
<sha256 hex of the exact body bytes>
```

The nonce is single-use. Requests outside ±300 seconds are rejected.

To require signed requests for all agent traffic, set `AGENT_AUTH_REQUIRE_SIGNED=true` after migrating every agent.

---

## Supervise a task and require approval

The admin credential acts as the human operator in this build: the `/console` page and `npm run approvals` CLI are admin-credential based, and there is no separate end-user login or approver account model yet. Supervision is opt-in per task.

### 1. Create a supervised task

```powershell
curl.exe -s -X POST http://127.0.0.1:4100/v1/admin/supervised-tasks `
  -H "Authorization: Bearer $admin" `
  -H "Content-Type: application/json" `
  -d '{
    "org_id":"org_demo",
    "task_id":"task_invoice",
    "agent_id":"agent_demo",
    "objective":"Find the latest invoice and summarise it by email.",
    "max_tool_calls":5,
    "max_duration_seconds":900,
    "approval_actions":["send_email"],
    "repetition_threshold":3
  }'
```

All limits are optional. `approval_actions` lists tool names that need a human decision. `repetition_threshold` is the number of identical prior calls allowed before the next one is blocked.

### 2. The first call asks for approval

The agent calls `send_email` normally. The gateway returns HTTP `202` with:

```json
{
  "decision": "REQUIRE_APPROVAL",
  "authorized": false,
  "executed": false,
  "execution_status": "NOT_EXECUTED",
  "reason_code": "APPROVAL_REQUIRED",
  "approval_id": "…",
  "approval_expires_at": "…"
}
```

Nothing is sent and no permission use is consumed. The request is also written to the enforcement audit chain with `decision: REQUIRE_APPROVAL` and the `approval_id`.

### 3. The operator reviews and decides

```powershell
# See pending requests, including the bounded recipient/subject/body preview.
curl.exe -s "http://127.0.0.1:4100/v1/admin/approvals?org_id=org_demo&status=pending" `
  -H "Authorization: Bearer $admin"

# Approve or reject.
curl.exe -s -X POST "http://127.0.0.1:4100/v1/admin/approvals/<approval_id>/approve?org_id=org_demo" `
  -H "Authorization: Bearer $admin" `
  -H "Content-Type: application/json" `
  -d '{"reason":"Recipient and text look correct."}'
```

### 4. The agent retries after approval

The agent repeats the same tool call with the same permission, task and arguments. A fresh `Idempotency-Key` is allowed: the approval is matched to the action content, not the key. The approved request is consumed atomically before the send, so it authorizes exactly one execution.

A rejected request blocks identical retries with `403 APPROVAL_REJECTED`. An expired request no longer matches, so a new request is created.

### Configuration

| Variable | Default | Meaning |
|---|---|---|
| `REQUIRE_SUPERVISED_TASK` | `false` | When `true`, any tool call whose task has no supervision record is refused with `TASK_NOT_SUPERVISED`. |
| `APPROVAL_TTL_SECONDS` | `900` | Lifetime of a pending approval request (bounded 30 s – 24 h). |
| `APPROVAL_RETENTION_DAYS` | `30` | Decided approvals (rejected/expired/consumed) are purged after this many days; live pending approvals are kept. |

### What supervision does not do

- It does not infer the objective. The objective is whatever an administrator records.
- It does not understand hidden model reasoning; it uses observable tool calls and the operation ledger.
- It provides an admin-credential operator console (`/console`) and CLI, but no end-user login or approver account model.
- It is per task. A permission bound to a task with no supervision record is only constrained by the signed permission unless `REQUIRE_SUPERVISED_TASK=true`.
- The approval summary stores a bounded preview of the proposed message (recipients, subject, first 2,000 body characters) so a human can review it. That content is deliberately absent from the hash-chained audit log.

### Operator console and CLI

Open `http://127.0.0.1:4100/console` in a browser. Enter the organization id and an administrator token with `supervision:*` and `approvals:*` scopes. The token is kept only in that tab's `sessionStorage` and is sent only to the same origin; the page holds no credential and cannot authorize anything without the admin API.

Equivalent command line:

```powershell
$env:AEG_ADMIN_TOKEN = "<admin token>"
npm.cmd run approvals -- list --org org_demo --status pending
npm.cmd run approvals -- approve <approval_id> --org org_demo --reason "Looks correct"
npm.cmd run approvals -- tasks --org org_demo --status active
npm.cmd run approvals -- complete task_invoice --org org_demo
```

Both surfaces call the existing authenticated admin routes. There is still no end-user login or approver account model; the administrator is the approver.

Stale approvals are marked `expired` before a list/get/decide, so the queue never shows an expired request as pending. The retention job additionally purges decided approvals after `APPROVAL_RETENTION_DAYS`.

---

## Tests

```powershell
npm.cmd test
```

The suite starts real gateway and Gmail mock processes, uses a fresh PostgreSQL database per suite, and asserts HTTP outcomes, MCP outcomes, operation-ledger state and downstream request counts.

| File | What it covers |
|---|---|
| `test/phase1.enforcement.test.ts` | Draft-only block, positive control, expiry/revocation/agent/org/task binding, unregistered tools, body-level permission escalation, input validation |
| `test/phase1.security.test.ts` | Authentication failures, transport limits, direct bypass rejection, audit-outage fail-closed, gateway downtime |
| `test/phase1.audit.test.ts` | Hash-chain verification, modified-row and deleted-row detection |
| `test/phase1.execution.test.ts` | `ALLOW` + `UNKNOWN` on ambiguous downstream failure; uncertain-operation replay |
| `test/phase2.storage.test.ts` | Fail-closed behavior and audited BLOCK on permission-store and operation-ledger outages |
| `test/phase2.test.ts` | Signature tampering, unknown issuer keys, permission-id conflicts, idempotent replay/conflict, usage exhaustion, coverage, MCP enforcement, MCP auth/JSON-RPC errors |
| `test/phase3.identity.test.ts` | Scoped/revoked/expired credentials, cross-agent rejection, signed requests, invalid signatures, stale timestamps, replay, scoped admins, admin rate limiting, credential leakage, issuer key rotation/revocation/expiry, concurrent rotation |
| `test/phase4.hardening.test.ts` | Production profile, HTTP secrets contract, cleartext-transport rejection, pepper rotation, shared DB rate limiter, admin audit tamper detection, retention, IPv6, migration drift, remote signer, external export, TLS/mTLS, tenant-scoped admin, default expiry, reconciliation |
| `test/phase5.hardening.test.ts` | Proxy trust/HSTS, production proxy-CIDR validation, outbound redirect refusal, export timestamp/nonce freshness, RLS with a non-superuser role, agent auth-failure limiting, replay auditing, bootstrap revocation, mid-request revocation |
| `test/phase6.sdk.test.ts` | Manifest validation and deny-by-default lookup, SDK config and fail-closed behavior, inconsistent-ALLOW downgrade, allowed/blocked SDK paths, local-executor gating, LangGraph-shaped node, HTTP/MCP decision equivalence |
| `test/phase7.mcpStdio.test.ts` | Stdio bridge forwarding, default injection, deterministic retries, fail-closed transport/response handling, notification handling, local input rejection, host-config merging, end-to-end ALLOW and TASK_DRAFT_ONLY through the bridge |
| `test/phase8.supervision.test.ts` | Supervised-task objective and activity, tool-call limit, repetition limit, approval request/approve/resume, rejected approval, completed task, and fail-closed `REQUIRE_SUPERVISED_TASK` |
| `test/phase9.operations.test.ts` | Approval expiry transitions, list/get/decide expiry accuracy, retry after expiry, retention purge of decided approvals with live pending and audit history preserved |
| `test/phase9.console.test.ts` | `/console` HTML under a nonce CSP, no embedded credentials, non-GET rejection, healthz phase 10 and MCP version 0.10.0, decision-key route fail-closed |
| `test/phase10.cedar.test.ts` | Real cedar-wasm version, `CEDAR_ALLOW`/`TASK_DRAFT_ONLY`/`PERMISSION_UNKNOWN`, deny-by-default with no permit, startup rejection of invalid policy/schema, content-addressed policy version, simulation, scoped `/v1/admin/policy`, audit `policy_id`/`policy_version` |
| `test/phase11.signedDecisions.test.ts` | Decision signature verification and tamper rejection, non-Ed25519 key rejection, gateway key publication, SDK accept/fail-closed for wrong key and stripped signature |
| `test/phase12.retry.test.ts` | Retry directive for every status, reconcile-first ambiguous send with no second provider send, SDK normalization of ambiguous ALLOW, no retry permission on a definitive ALLOW |
| `test/phase13.telemetry.test.ts` | Phase marker, W3C trace continuation/echo and rejection of invalid input, scoped JSON/Prometheus metrics, decision counters, audit `trace_id` and policy version |
| `test/phase14.adversarial.test.ts` | Hostile-body parser fuzz (never 5xx, no stack leak, 413 too large), path/method/MCP bypass matrix, cross-agent/org/revoked/expired permissions, idempotency-key reuse, Cedar lookalike/injection values |

On this Windows machine PGlite initialization takes roughly 10–35 seconds per process, so the suite takes several minutes. That is a local environment property, not gateway enforcement latency.

### Evidence

```powershell
npm.cmd run demo
```

Writes `evidence/phase3-evidence.json` containing:

- the raw BLOCK response and audit event;
- the Gmail mock authorized-send count before and after the blocked action;
- the positive-control execution;
- the idempotent replay and its unchanged downstream count;
- the rejected direct bypass;
- the audit verification report;
- the coverage report;
- an explicit limitation list.

Phase 4 adds `evidence/phase4-run.txt` (hardening suite), `evidence/phase5-run.txt`
(Phase 5 hardening suite), `evidence/phase6-run.txt` (Phase 6 manifest/SDK suite),
`evidence/phase7-run.txt` (Phase 7 stdio bridge suite), `evidence/phase7-e2e.txt`
(grant → bridge → stdio entrypoint against a real gateway), `evidence/phase8-run.txt`
(Phase 8 supervision/approval suite), `evidence/phase9-operations.txt` (Phase 9
approval expiry/retention suite), `evidence/phase9-console.txt` (Phase 9 console
suite), `evidence/phase10-cedar.txt` (Phase 10 Cedar suite),
`evidence/phase11-signed.txt` (signed decisions), `evidence/phase12-retry.txt`
(retry contract), `evidence/phase13-telemetry.txt` (metrics/tracing),
`evidence/phase14-adversarial.txt` (adversarial/bypass),
`evidence/benchmark.txt` (enforcement-path microbenchmark),
`evidence/phase4-rerun.txt` (Phase 4 suite re-run alone after one
environment-induced PGlite hang in the combined run), `evidence/test-run.txt`
(full suite) and `evidence/typecheck.txt`. The demo remains the end-to-end
enforcement evidence; the hardening, bridge, supervision, operations, policy,
signature, retry, telemetry and adversarial suites are the evidence for the
Phase 4-10 controls.

Infrastructure evidence comes from `scripts/validate-infra.ts`, which writes
`evidence/infra-pg.txt`, `infra-secrets.txt`, `infra-signer.txt`,
`infra-audit-export.txt`, `infra-mtls.txt` and `infra-pki.txt`;
`evidence/fuzz.txt` records a randomized parser run. `evidence/infra-pg-ci.txt`
and `evidence/infra-backup-ci.txt` are the server PostgreSQL and backup/restore
results committed by the GitHub Actions run itself.

### Releasing

Push a tag; the release workflow is the gate.

```bash
git tag -a v0.10.1 -m "0.10.1"
git push origin v0.10.1
```

`.github/workflows/release.yml` re-runs the type check and the full suite on the
tagged commit, then builds the archive with `git archive` (tracked files only,
so secrets and `node_modules` cannot be published by mistake), writes
`SHA256SUMS.txt`, generates a CycloneDX SBOM with `npm sbom`, and creates the
GitHub release. If the tests fail, no release is created.

Security scanning: CodeQL (`security-extended`) runs on every push to `main` and
weekly; Dependabot opens grouped updates for npm and GitHub Actions. Neither is
an independent review.

### Operating, restoring and rotating

`docs/OPERATIONS.md` is the runbook: health and readiness semantics, the five
systemd units, credential and pepper rotation with the exact admin calls, issuer
key retire/revoke order, the decision-signing key swap, reconciling `UNKNOWN`
outcomes, and a restore that starts from a `pg_dump` archive. `CONTRIBUTING.md`
has the review bar and `CHANGELOG.md` the release history.

Containers: `Dockerfile` builds a Node 24 slim image with production
dependencies only, runs as uid 10001 and answers `/healthz`; every push builds
and boots it. A tag also publishes it to GHCR next to the zip.

---

## Validating the blocked items

Some controls need software this machine does not have (a TLS proxy, a secrets
manager, an HSM, or a server PostgreSQL instance). `infra/` contains the smallest
real stack that exercises those code paths, and `scripts/validate-infra.ts` turns
each run into an evidence file. `infra/README.md` is the full runbook. Server
PostgreSQL has already been validated this way in GitHub Actions; the rest still
needs a host.

```bash
node scripts/validate-infra.ts all      # every reachable check
node scripts/validate-infra.ts pg       # server PostgreSQL + RLS
node scripts/validate-infra.ts mtls     # real X.509 chain on the listener
node scripts/fuzz-parsers.ts 10000      # randomized parser fuzzing
```

A check whose dependency is missing reports `SKIP` with the reason; it never
reports a pass. Two free routes cover the account-free part of that list:

- **GitHub Actions** — `postgres-rls`, `infra-local` and `fuzz-smoke` jobs run on
  every push and upload the evidence files. No account beyond GitHub.
- **One Always-Free VM** — `sudo bash infra/provision-ubuntu.sh` installs Node,
  Docker, SoftHSM2 and rclone, generates every secret and key at mode 0600, and
  starts the secrets broker, HTTP signer and audit receiver as systemd services.

What this changes in the status: the `pg` adapter, migrations and forced RLS are
now validated on a real server PostgreSQL by CI (`evidence/infra-pg-ci.txt`), a
`pg_dump`/`pg_restore` drill reproduces the schema, rows, checksums and policies
in a second database (`evidence/infra-backup-ci.txt`), and the container image is
built and booted in CI. The CI job pairs the server image with the runner's
`pg_dump` major (`evidence/infra-pg-setup-ci.txt`); a mismatched client/server
pair is reproduced as failing in `evidence/infra-backup-mismatch.txt`, and the
local Windows PostgreSQL 17 run is in `evidence/infra-backup.txt`. The secrets-provider, HTTP-signer, audit-receiver and
mTLS checks were run locally. It does **not** close HSM/KMS, egress enforcement on
a real network, a paid penetration test, or point-in-time recovery, and it does
not make the build production-ready.

---

## API

### `POST /v1/tools/send_email`

Headers:

- `Authorization: Bearer <agent token>` **or** the signed-request headers above (required)
- `Content-Type: application/json` (required)
- `Idempotency-Key: <8-128 chars>` (required)

Body:

```json
{
  "task_id": "task_send_001",
  "permission_id": "0f0f0f0f-0000-4000-8000-000000000000",
  "arguments": {
    "to": "customer@example.com",
    "subject": "Your order",
    "body": "Hello",
    "reply_to": "support@example.com"
  }
}
```

`to` accepts a string or an array (maximum 10 recipients). Unknown fields are rejected. Header control characters are rejected.

### `POST /v1/mcp` (HTTP JSON-RPC)

Supports `initialize`, `ping`, `tools/list` and `tools/call` for `send_email`. `tools/call` arguments are the flattened tool fields:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "send_email",
    "arguments": {
      "task_id": "task_send_001",
      "permission_id": "0f0f0f0f-0000-4000-8000-000000000000",
      "to": "customer@example.com",
      "subject": "Your order",
      "body": "Hello"
    }
  }
}
```

Uses the same agent credential and `Idempotency-Key` header. The gateway's decision is returned in `result.structuredContent`; `result.isError` is `true` for any blocked or unexecuted action.

MCP hosts that only support stdio should launch `src/mcp/stdio.ts` instead of calling this endpoint directly. The bridge adds the credential header, forwards each JSON-RPC message, and preserves the same decision shape. See "Use it from Claude Desktop, Cursor or OpenCode" above.

### Reference SDK (`src/sdk/`)

The SDK wraps the same envelope and fails closed. It refuses plaintext non-loopback base URLs, refuses redirects, and returns a normalized `BLOCK` when the gateway is unreachable or returns an inconsistent decision.

```ts
import {
  EnforcementClient,
  defineProtectedTool,
  createLangGraphToolNode,
} from './src/sdk/index.ts';

const client = new EnforcementClient({
  baseUrl: 'https://gateway.internal',
  token: agentToken,
});

const sendEmail = defineProtectedTool({ client, tool: 'send_email' });
const outcome = await sendEmail.invoke({
  task_id: 'task_send_001',
  permission_id: '0f0f0f0f-0000-4000-8000-000000000000',
  arguments: { to: 'customer@example.com', subject: 'Your order', body: 'Hello' },
});

if (outcome.decision.decision !== 'ALLOW' || !outcome.executed) {
  // blocked, approval required, or failed: do not execute anything locally.
}
```

`localExecute` is only for authorize-only tools; it is never called after a BLOCK or after the gateway already executed the tool. `createLangGraphToolNode` returns a `(state) => stateUpdate` function with no LangGraph dependency.

### `GET /healthz`, `GET /readyz`

Liveness and database readiness.

### `GET /v1/gateway/decision-key`

Publishes the Ed25519 key id, algorithm and public key used to sign enforcement decisions. Returns `404 DECISION_SIGNING_NOT_CONFIGURED` when no signer is configured.

### `GET /console`

Admin-credential operator console for supervised tasks and approvals. Served as static HTML with a per-response nonce CSP, `no-store` and `X-Frame-Options: DENY`. The page contains no credential; it calls the admin API below from the browser.

### Admin API

See the credential/key table above, plus:

- `GET /v1/admin/audit/events?org_id=org_demo&limit=50` — `audit:read`
- `GET /v1/admin/audit/verify?org_id=org_demo` — `audit:read`
- `POST /v1/admin/audit/export?org_id=org_demo` — `audit:read`
- `GET /v1/admin/admin-audit?org_id=org_demo` — `audit:read`
- `GET /v1/admin/admin-audit/verify?org_id=org_demo` — `audit:read`
- `GET /v1/admin/coverage` — `coverage:read`
- `GET /v1/admin/policy` — `policy:read` (active policy id, content version, Cedar version, schema and policy text)
- `GET /v1/admin/metrics` — `metrics:read` (JSON counters and latency aggregates)
- `GET /v1/admin/metrics/prometheus` — `metrics:read` (Prometheus text exposition)
- `POST /v1/admin/permissions` — `permissions:write`
- `GET /v1/admin/permissions?org_id=org_demo&limit=50` — `permissions:read`
- `POST /v1/admin/permissions/:id/revoke` — `permissions:write`
- `GET /v1/admin/operations?org_id=org_demo&status=PENDING` — `operations:read`
- `POST /v1/admin/operations/:id/mark-unknown?org_id=org_demo` — `operations:write`
- `POST /v1/admin/operations/:id/reconcile?org_id=org_demo` — `operations:write`
- `GET /v1/admin/supervised-tasks?org_id=org_demo&status=active` — `supervision:read`
- `POST /v1/admin/supervised-tasks` — `supervision:write`
- `GET /v1/admin/supervised-tasks/:task_id/activity?org_id=org_demo` — `supervision:read`
- `POST /v1/admin/supervised-tasks/:task_id/complete?org_id=org_demo` — `supervision:write`
- `GET /v1/admin/approvals?org_id=org_demo&status=pending` — `approvals:read`
- `POST /v1/admin/approvals/:id/approve?org_id=org_demo` — `approvals:write`
- `POST /v1/admin/approvals/:id/reject?org_id=org_demo` — `approvals:write`

These are read/administration endpoints, not part of the agent surface.

---

## Project layout

```
src/
  server.ts                    gateway entrypoint
  issuerServer.ts              optional HTTP permission-signing service
  gateway.ts                   HTTP and MCP routing, request blocks
  validation.ts                strict request validation
  policy/cedar.ts             real Cedar engine, validation, simulation, versioning
  policy/send_email.cedar     Cedar permit policy
  policy/schema.cedar.json    Cedar schema
  policy/deterministic.ts     compatibility re-export of the Cedar evaluator
  auth/agentAuth.ts            bearer header extraction
  identity/tokens.ts           scoped token generation, peppered hashing, scopes
  identity/agentStore.ts       agent/credential lifecycle and authentication
  identity/adminStore.ts       scoped administrator credential lifecycle
  identity/nonces.ts           single-use request nonce store
  identity/requestSignature.ts Ed25519 request canonicalization and verification
  agents/registry.ts           bootstrap agent registry loader
  permissions/crypto.ts        Ed25519 payload validation, signing and verification
  permissions/store.ts         permission records, atomic usage consumption
  permissions/keys.ts          bootstrap issuer public key loading
  permissions/keyring.ts       issuer key lifecycle (active/retired/revoked)
  permissions/issuer.ts        issuer keypair and payload helpers
  idempotency/operations.ts    operation ledger and replay/conflict handling
  enforcement/service.ts       authorization → audit → execution pipeline
  enforcement/retryPolicy.ts   explicit retry/reconcile directive per outcome
  observability/telemetry.ts   request/decision metrics and W3C trace context
  security/decisionSigning.ts  Ed25519 signing/verification of decisions
  supervision/store.ts         supervised tasks, limits and repetition checks
  approvals/store.ts           durable, single-use approval requests
  approvals/summary.ts         bounded approval preview for send_email
  admin/console.ts             self-contained operator console HTML
  audit/store.ts               PostgreSQL audit store + hash chain
  audit/eventHash.ts           canonical event hashing
  downstream/gmailClient.ts    protected downstream client
  gmailMock.ts                 counting Gmail test double
  admin/router.ts              scoped admin API
  coverage/registry.ts         PROTECTED / UNPROTECTED / UNKNOWN report
  tools/contract.ts            shared authorization request/decision contract
  tools/manifest.ts            versioned, deny-by-default tool manifest
  tools/sendEmail.ts           send_email descriptor and gateway manifest
  sdk/client.ts                fail-closed enforcement HTTP client
  sdk/protectedTool.ts         defineProtectedTool / protectTool wrapper
  sdk/langgraph.ts             LangGraph-shaped node adapter (no dependency)
  mcp/stdioBridge.ts           stdio JSON-RPC relay to POST /v1/mcp
  mcp/stdio.ts                 MCP stdio entrypoint for Claude/Cursor/OpenCode
  mcp/config.ts                host config generation and safe merge
  security/secrets.ts          env/file/http secrets providers
  security/rateLimit.ts        in-process and shared database rate limiters
  security/ip.ts               IPv4/IPv6 allow-list checks
  security/requestTransport.ts trusted-proxy and HSTS decision from the request
  issuer/service.ts            local and remote (HSM/KMS broker) permission signing
  util/transport.ts            HTTPS-or-private guard for bearer-carrying service URLs
  util/url.ts                  shared HTTPS-or-loopback guard for SDK and MCP bridge
  db/database.ts               database adapter and versioned migration runner
  db/tenant.ts                 tenant context helper for row-level security
  audit/adminStore.ts          tamper-evident administrator audit chain
  audit/export.ts              HMAC-signed external audit export
  reconciliation/service.ts    provider idempotency-key lookup
  maintenance/retention.ts     derived-record purge
  server/httpServer.ts         TLS/mTLS server factory
  cli/audit.ts                 audit inspection CLI
  dev/harness.ts               dev/test process harness
config/                        integration coverage + example agent registry
db/migrations/                 audit, permission, operation and identity schemas
test/                          automated tests
scripts/demo.ts                evidence generator
scripts/credential.ts          development identity bootstrap
scripts/issue-permission.ts    local issuer CLI
scripts/mcp-grant.ts           development permission creation for the MCP demo
scripts/approvals.ts           operator CLI for tasks and approvals
scripts/setup-mcp.ts           one-command MCP host config installer
scripts/mcp-smoke.ts           end-to-end bridge setup check
scripts/remove-bootstrap.ts    revoke the bootstrap administrator credential
scripts/benchmark.ts           CPU-path benchmark
scripts/validate-infra.ts      server PostgreSQL, sidecar, mTLS and fuzz validation harness
scripts/fuzz-parsers.ts        randomized request-path parser fuzzing
infra/                         validation stack: compose, brokers, signer, receiver, PKI, runbook
.github/workflows/             CI, nightly fuzz
evidence/                      generated evidence
```

---

## What this does NOT protect (yet)

- **Direct calls with an independently held credential.** The gateway protects the path that uses its credential. It cannot block an agent that has its own Gmail key. Coverage reports that path as `UNPROTECTED`; no bypass detection is claimed.
- **MCP tools other than `send_email`, arbitrary HTTP tools and an HTTP proxy/middleware mode.** The manifest, HTTP/MCP adapters, stdio bridge and LangGraph-shaped SDK node exist, but only `send_email` is registered. The MCP endpoint is request/response JSON-RPC, not Streamable HTTP/SSE.
- **Enforcement if the AI client is not configured to use the bridge.** The stdio bridge cannot stop a host that also has its own provider credential and calls the provider directly; egress control or credential custody is still required.
- **A published or cross-language SDK.** `src/sdk/` is a reference client that fails closed, checks decision shape and verifies a configured Ed25519 decision signature; it is not published to a registry and has no cross-language conformance suite yet.
- **An end-user login and approver accounts.** `/console` and `npm run approvals` are admin-credential operator surfaces, not an end-user approval UI; there is no separate user/tenant self-service dashboard.
- **Automatic objective inference or hidden-reasoning analysis.** Supervision uses the objective an administrator records and observable tool calls.
- **Policy authoring UI, hot reload and external trace/metrics exporters.** Policy and schema are startup-loaded files; metrics are scraped from the authenticated endpoint. **Egress enforcement is a host firewall, not gateway code:** `infra/egress/` provides a default-drop nftables template for the agent host, rendered and syntax-checked in CI, but never deployed on a real network here.
- **Supervision of every task by default.** It is opt-in per task unless `REQUIRE_SUPERVISED_TASK=true`.
- **Real HSM/KMS-backed issuer or decision keys.** The remote-signer interface exists and is tested with a file-backed signer; no HSM/KMS was integrated and the PKCS#11 path is unvalidated.
- **TLS on the optional issuer service.** It serves plain HTTP; bind it to a private network behind TLS termination.
- **Server PostgreSQL inside the test suite.** The suite still runs on PGlite; server PostgreSQL is validated by the separate CI `postgres-rls` job (11/11 checks in `evidence/infra-pg-ci.txt`), not by the 126 tests.
- **Operation on a real provider.** Reconciliation is tested against the Gmail mock, not a live email provider.
- **Operationally validated external audit storage.** Export is HMAC-signed and checkpointed, but the customer must store the checkpoint outside the gateway operator's control.
- **Real proxy/CA mTLS validation.** TLS/mTLS is exercised with generated certificates (trusted client accepted, missing and other-CA clients rejected); a deployment's real CA and proxy are still required.
- **Tamper-proof audit.** The chain is tamper-evident; a database administrator could rewrite both data and hashes.
- **PostgreSQL row-level security validated beyond the CI harness.** Policies are tested on PGlite with a non-superuser role and the CI `postgres-rls` job asserts forced RLS and cross-tenant write denial on a server PostgreSQL (`evidence/infra-pg-ci.txt`); a customer's own ownership, connection-pool and replica model is still not validated.
- **Receiver-side audit-export replay storage.** Batches carry a timestamp and nonce; the customer receiver must enforce freshness and persist seen nonces.

See `SECURITY_ARCHITECTURE.md` for the control design and `REMEDIATION_PLAN.md` for the per-limitation status classification. See `DEVELOPMENT_STATUS.md` for the full risk register and `PHASE0_AUDIT.md` for the pre-build repository audit.

---

## Roadmap to the requested target architecture

The ten requested workstreams are recorded here with their honest status. None of
the unimplemented items is claimed, and adding them to the roadmap does not make
the build production ready.

| # | Requirement | Status |
|---|---|---|
| 1 | Universal enforcement for MCP, HTTP APIs and LangGraph tools | PARTIAL — one versioned manifest and descriptor validator shared by HTTP, MCP and the stdio bridge for `send_email`, plus a LangGraph-shaped SDK node; no proxy mode or generic third-party adapters |
| 2 | Cedar policy engine, deny-by-default | IMPLEMENTED AND TESTED — official `cedar-wasm` 4.15.0, file-loaded policy/schema, strict startup validation, simulation, content-addressed version, scoped policy endpoint and audit version fields; no authoring UI or hot reload |
| 3 | Agent/user/tenant/workload/delegated identity separation | PARTIAL — agent, admin and tenant separation; no user/workload/delegation |
| 4 | Secret isolation, rotation, revocation, least privilege | IMPLEMENTED AND TESTED locally; real secrets manager/HSM/KMS BLOCKED |
| 5 | Timeouts, retries, idempotency, approval gates, bypass protection | IMPLEMENTED AND TESTED for code-side controls - timeouts, explicit retry/reconcile directive, idempotency, reconciliation, approval gates, call/duration limits, repetition detection; egress/bypass enforcement is a host firewall template (`infra/egress/`), reviewed and CI-checked but not deployed here |
| 6 | Verifiable audit, reliable persistence, external export | IMPLEMENTED AND TESTED locally; WORM/customer storage BLOCKED |
| 7 | PostgreSQL verification, migrations, observability, backups, recovery | PARTIAL - migrations/RLS validated on PGlite and server PostgreSQL in CI (`evidence/infra-pg-ci.txt`; client/server versions in `evidence/infra-pg-setup-ci.txt`), `pg_dump`/`pg_restore` drill in CI (`evidence/infra-backup-ci.txt`), container image built and booted, metrics/tracing tested; PITR, failover and customer-cluster validation missing |
| 8 | Adversarial, cross-tenant, bypass and failure-injection tests | IMPLEMENTED AND TESTED — dedicated adversarial/bypass matrix and parser fuzzing; continuous coverage-guided fuzzing and external pen-testing not done |
| 9 | Integration SDK for protected tools | PARTIAL — fail-closed reference client with signed-decision verification, protected-tool wrapper, LangGraph-shaped node, stdio MCP bridge and conformance tests; publishable package and cross-language suite missing |
| 10 | SaaS and genuinely enforceable self-hosted deployments | NOT IMPLEMENTED / BLOCKED - no SaaS control plane; egress control exists only as an agent-host nftables template |

Design constraints for these workstreams are in `SECURITY_ARCHITECTURE.md` §13; the
suggested implementation order is in `DEVELOPMENT_STATUS.md` §10.
