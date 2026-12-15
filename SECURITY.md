# Security policy

## What this project is

The AI Enforcement Gateway is a reference implementation of an enforcement
control plane: it makes an authorization decision for a tool call, records it in
a hash-chained audit log, and executes the call itself. It is not a hosted
service, and no production deployment is operated by this repository.

Deployment-dependent controls - egress enforcement, HSM/KMS key custody, a real
certificate authority, customer-controlled audit storage - are the operator's
responsibility. The README and `DEVELOPMENT_STATUS.md` state which of those are
validated and which are not; please read the "Limitations" section before
reporting a design gap, because items already listed there are known.

## Reporting a vulnerability

**Preferred: GitHub private vulnerability reporting.** Open the repository's
**Security** tab, then **Report a vulnerability**. That creates a private
advisory visible only to the maintainers. It needs no email address and no
account beyond GitHub.

Please do not open a public issue for anything that could let a caller:

- obtain a decision without a valid signed permission,
- execute a tool after a BLOCK, FAILED or UNKNOWN outcome,
- read, forge or delete audit history,
- cross a tenant, agent, task or organization boundary,
- recover a credential, signing key, pepper or secret from logs or responses,
- make the request path return a 5xx with an internal stack trace.

## What to include

- The commit you tested (`git rev-parse HEAD`).
- Whether you ran the test suite or a deployed instance.
- The smallest request or script that reproduces it.
- The observed and expected behaviour.
- If a secret is involved, say what kind, never paste a live value.

## What to expect

- Acknowledgement within 7 days.
- An assessment within 30 days: accepted, needs more information, or out of
  scope with a reason.
- Accepted reports get a fix, a regression test and credit in `CHANGELOG.md`
  unless you ask to stay anonymous.
- No bounty is offered. There is no budget for one, and saying so is better than
  implying otherwise.

## Scope

In scope: everything in `src/`, `scripts/`, `db/migrations/`, `infra/` and the
reference SDK.

Out of scope: findings that depend on a deployment having skipped a documented
control (for example running with `AUTH_MODE=bearer` in production, a
superuser database role, or an agent that holds its own provider credential),
and reports generated solely by a scanner without a demonstrated impact.

## Supported versions

Only the latest tagged release is supported. This is a pre-1.0 project; fixes
land on `main` and in the next tag.
