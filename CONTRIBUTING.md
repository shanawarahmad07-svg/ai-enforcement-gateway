# Contributing

This is a security control, so the bar is higher than "tests pass".

## Before you open a pull request

```sh
npm ci
npm run typecheck
npm test          # ~10-20 minutes; PGlite is slow to start
npm run fuzz      # optional but cheap
```

If your change touches the database schema, the migrations runner, or RLS, also
run the infrastructure harness if you have PostgreSQL available:

```sh
node scripts/validate-infra.ts pg
PG_ADMIN_URL=postgres://... node scripts/pg-backup-drill.ts
```

## Non-negotiables

- **Never weaken a control to make a test pass.** No skipped assertions, no
  loosened timeouts, no removed negative test. If a test is wrong, explain why in
  the pull request and change the test deliberately.
- **Fail closed.** A new code path that cannot decide must deny, not allow.
- **No new tool.** `send_email` is the only registered tool by design. Adding one
  is an architecture change, not a feature request.
- **No secrets in the tree.** No tokens, keys, peppers or real recipient
  addresses in code, tests, fixtures or evidence.
- **State what is validated.** If you cannot test something in this environment,
  say so in `DEVELOPMENT_STATUS.md` and classify it honestly.

## Style

- TypeScript executed directly by Node 24+; no build step, no transpiler.
- ESM only, explicit `.ts` extensions in imports.
- Comments explain a decision, not a line of code.
- Keep the test file naming: `test/phaseN.<area>.test.ts`.

## Commits

Imperative subject, then a body that says what changed and why, including what
was not validated. Example:

```
Fix test discovery on Node 24

Node 24 treats a bare directory argument to `node --test` as a module path and
exits with MODULE_NOT_FOUND. Pass an explicit glob instead. Verified on a local
Node 24.24.0 and in CI.
```

## Reporting a vulnerability

Do not open an issue. Use GitHub's private vulnerability reporting, described in
`SECURITY.md`.

## Licence

By contributing you agree that your contribution is licensed under the MIT
licence in `LICENSE`.
