## What changed

<!-- One paragraph. What behaviour is different after this change? -->

## Why

<!-- The problem, not the patch. -->

## Verification

<!-- What you actually ran, and what it printed. Not "tests pass". -->

- [ ] `npm run typecheck`
- [ ] `npm test`
- [ ] `node scripts/validate-infra.ts all` (only if this touches schema, RLS or a sidecar)

## Classification

<!-- Delete the lines that do not apply. -->

- IMPLEMENTED AND TESTED
- IMPLEMENTED BUT NOT FULLY VALIDATED - say what is missing
- BLOCKED BY MISSING INFRASTRUCTURE - say which
- NOT IMPLEMENTED

## Security checklist

- [ ] No secret, token, key, pepper or real recipient address in the diff or the fixtures.
- [ ] No existing control, test or policy was weakened to make this pass.
- [ ] New failure paths fail closed.
- [ ] `send_email` is still the only registered tool and Cedar is still the evaluator.
