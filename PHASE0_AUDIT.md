# PHASE 0 — REPOSITORY AND SECURITY AUDIT

Date: 2026-12-06
Auditor: build agent
Scope: the machine workspace provided for this task (`C:\Users\Ascc`)

> **Historical document.** This is the pre-build audit and Phase 1 plan. Phase 1 has since shipped using a trusted `config/tasks.json` registry, and Phase 2 replaced that registry with signed Ed25519 permission records. References below to a task registry describe the Phase 1 design at the time of the audit, not the current Phase 2 implementation. See `README.md` and `DEVELOPMENT_STATUS.md` for the current state.

## 1. What already exists?

There is **no existing AI Enforcement Gateway repository**. The workspace is a Windows home directory. The only code-like directories found were unrelated to this product:

- `C:\Users\Ascc\avenor-test` — a standalone stock-price research script (`avenor.js`, `audit.js`, `avenor_engine.js`). Unrelated.
- `C:\Users\Ascc\Desktop\Avenor*`, `Downloads\*AVENOR*` — unrelated Avenor projects, not an enforcement gateway.
- A search for `package.json` files mentioning gateway/enforcement/Cedar/MCP under Desktop, Documents and Downloads returned nothing.

A new project was created at `C:\Users\Ascc\ai-enforcement-gateway`.

## 2. What genuinely works?

Nothing for this product existed before this build. There was no gateway, no policy engine integration, no audit schema, no tests, and no documentation to preserve.

## 3. What is incomplete?

Not applicable to a greenfield build. Everything listed in Phase 2–7 is intentionally incomplete.

## 4. What is mocked or simulated?

| Component | Status | Notes |
|---|---|---|
| Gmail API | **Intentional test double** | `src/gmailMock.ts` is a real HTTP server that requires the gateway-held bearer credential and counts accepted sends. It is not a Gmail client. |
| PostgreSQL | **Real PostgreSQL engine, embedded** | Local runs and tests use `@electric-sql/pglite`, a WASM build of PostgreSQL. A `pg` adapter exists for a server PostgreSQL via `DATABASE_URL`, but it could not be exercised here because Docker/PostgreSQL are not installed. |
| Cedar | Not present | Deliberately deferred to Phase 3. Phase 1 uses one deterministic hard-coded rule. |
| LLM | Not present | Phase 1 does not use an LLM at all, so enforcement is independent of LLM availability. |

## 5. Security vulnerabilities and risks found

Because there was no code, there were no inherited application vulnerabilities. Environment risks that affect this build:

1. **No Docker, no server PostgreSQL, no psql** on the machine. Local verification therefore uses embedded PostgreSQL. The production `pg` path is implemented but unverified here.
2. **No git** installed. Version control was not available.
3. **No TLS termination** in the Phase 1 process. The gateway binds loopback by default and must sit behind a TLS proxy before any network exposure.
4. **PGlite startup is slow on this machine** (roughly 20–30 seconds, likely Windows filesystem/AV overhead). This is not suitable for production.
5. **No rate limiting**, so authenticated or unauthenticated callers can force audit writes. This is a Phase 6 item and a documented limitation.
6. **Static JSON agent/task registries**, read at startup. They are trusted configuration, but they are not signed permission records yet.

## 6. What should be removed?

Nothing. The unrelated Avenor files were left untouched. No existing file was deleted or overwritten.

## 7. What should be retained?

- The unrelated Avenor work: untouched.
- Node.js 26 runtime: capable of running TypeScript directly and of hosting the Phase 1 gateway without a build step.
- PostgreSQL as the audit store: retained, via embedded PostgreSQL locally and `pg` for server deployments.

## 8. What architecture changes are necessary?

Greenfield decisions:

- **One backend language:** TypeScript on Node.js. No Go backend, no competing implementations.
- **No unnecessary infrastructure:** no Kafka, no Kubernetes, no microservices, no Redis in Phase 1.
- **Trusted task registry:** the agent cannot submit its own permission level. Task permissions are loaded server-side from `config/tasks.json`. This closes the most important Phase 1 design hole before signed permissions arrive in Phase 2.
- **Credential boundary:** the Gmail credential exists only in the gateway process. The Gmail mock rejects direct unauthenticated calls. This is what makes the Phase 1 fail-closed evidence meaningful.
- **Write-ahead audit:** the decision audit record is written before downstream execution. If audit storage is unavailable, an ALLOW cannot execute.
- **Separate decision and execution events:** the gateway never conflates authorization with confirmed execution.
- **Cedar remains locked for Phase 3.** It is not replaced with ad-hoc rule engines that would be harder to migrate.

## 9. What dependencies are missing?

Added for this phase:

- `@electric-sql/pglite` — embedded PostgreSQL for local dev/tests.
- `pg` — server PostgreSQL adapter.
- `typescript`, `@types/node`, `@types/pg` — type checking only (no build step).

Still missing and intentionally deferred:

- Cedar implementation/SDK (Phase 3).
- Next.js dashboard (Phase 5).
- Docker images and Compose (Phase 6).
- MCP SDK and LangGraph integration (Phase 2/7).
- Object-storage export SDK for customer audit export (Phase 6).

## 10. Exact implementation plan for Phase 1

**Scope (only this):**

1. `POST /v1/tools/send_email` HTTP endpoint.
2. Bearer agent authentication against a trusted hashed-key registry.
3. Strict JSON/email input validation, body-size cap, unknown-field rejection.
4. Trusted server-side task lookup with agent binding, org binding, revocation and expiry checks.
5. One deterministic rule: `task.permission == draft_only` → `BLOCK`.
6. `ALLOW` executes through the gateway-held Gmail credential against a counting Gmail mock.
7. One append-only PostgreSQL audit decision row per enforcement event, written before execution, with per-org hash chaining.
8. Read-only admin endpoints for audit inspection and chain verification.
9. Tests proving: block with zero downstream calls, positive-control execution, auth failure, validation failure, task-binding failure, audit failure fail-closed, direct bypass rejection, gateway downtime behavior, and tamper detection.

**Explicitly out of scope in Phase 1:** MCP proxy, signed permissions, Cedar, approvals, dashboard, AI layer, idempotency, egress control, policy versioning, UI.

**Acceptance condition:** one test proves that a draft-only task attempting `send_email` receives `BLOCK` and the Gmail mock's authorized send count remains `0`. Evidence must come from a real HTTP server and a real database, not from a stub return value.
