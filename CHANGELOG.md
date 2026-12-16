# Changelog

All notable changes. This project is pre-1.0 and says so everywhere else; this
file is no exception.

## 0.10.1 - 2026-12-16

### Fixed

- Release workflow container publish. In the v0.10.0 run the gate and release
  assets succeeded, but GHCR accepted every layer and the image manifest and
  then rejected the tagged index PUT, leaving one untagged package version and
  no `0.10.0`/`latest` tag. The image job now builds with Buildx as a single
  `linux/amd64` image manifest without the provenance/SBOM attestation index,
  retries the push up to three times (already-uploaded layers are reused), and
  inspects both published tags before reporting success. Application code and
  enforcement behavior are unchanged from 0.10.0.

## 0.10.0 - 2026-12-16

### Enforcement

- Cedar policy evaluation through the official `cedar-wasm` engine: policy and
  schema validated at startup, content-addressed policy version recorded on every
  decision, simulation endpoint and scoped policy read.
- Ed25519-signed enforcement decisions; the reference SDK verifies them and fails
  closed on a missing, invalid or unexpected-key signature.
- Explicit `retry` directive on every response; an ambiguous provider outcome
  requires reconciliation and is never blind-retried.
- Scoped request/decision metrics (JSON and Prometheus), W3C trace-context
  continuation into the audit chain.
- Adversarial matrix: hostile bodies, path/method/MCP bypass attempts,
  cross-agent/org/revoked/expired permissions, idempotency reuse, Cedar lookalike
  values.

### Infrastructure validation

- `scripts/validate-infra.ts`: `pg`, `secrets`, `signer`, `audit-export`, `mtls`,
  `pki`. A missing dependency reports SKIP, never a pass.
- Server PostgreSQL validated in CI: six migrations through the `pg` adapter,
  checksum verification, `gateway_app` is not a superuser and is `NOBYPASSRLS`,
  forced RLS on seven tenant tables, cross-tenant `UPDATE`/`DELETE` affecting zero
  rows. The CI job pairs the server image with the runner's `pg_dump` major
  (PostgreSQL 18.7 server with matching `pg_dump`/`pg_restore` 18.7 in the
  recorded run). Evidence: `evidence/infra-pg-ci.txt`, versions in
  `evidence/infra-pg-setup-ci.txt`.
- Backup and restore drill on real PostgreSQL: `pg_dump --format=custom`,
  `pg_restore` into a second database, then migration checksums, seeded rows, RLS
  flags and policy counts compared. Evidence: `evidence/infra-backup-ci.txt`; a
  client/server major mismatch failing the restore is reproduced in
  `evidence/infra-backup-mismatch.txt`, and the local Windows/PostgreSQL 17 run
  is in `evidence/infra-backup.txt`.
- Randomised parser fuzzing (`scripts/fuzz-parsers.ts`), 10,000 iterations
  locally, 5,000 per CI run, four seeds nightly.

### Deployment

- `Dockerfile`: Node 24 slim, no compiler or dev dependencies in the image,
  non-root uid 10001, `/healthz` health check. Built and booted in CI.
- Release workflow: a `v*` tag re-runs typecheck and the full suite, then
  publishes a zip built with `git archive`, `SHA256SUMS.txt`, a CycloneDX SBOM,
  and a GHCR image tagged with the version and `latest`.
- `infra/egress/`: default-drop nftables policy for the agent host, rendered and
  syntax-checked in CI. This is what closes the "agent calls the provider
  directly" path; it has not filtered a real network in this repository.
- `infra/observability/`: Prometheus scrape config and three starter alerts over
  metrics that exist.
- CodeQL (`security-extended`) and grouped Dependabot updates.

### Security

- `SECURITY.md`: private vulnerability reporting, scope, and an honest "no
  bounty".

### Fixed

- Test discovery on Node 24: `node --test test/` treats the directory as a module
  path and exits with `MODULE_NOT_FOUND`; the script now passes an explicit
  `test/*.test.ts` glob.

### Not done

Hardware HSM/KMS key custody, an independent penetration test, horizontal
scaling, point-in-time recovery proven against a provider, and customer-side WORM
storage. See `DEVELOPMENT_STATUS.md` section 10 for the full list.
