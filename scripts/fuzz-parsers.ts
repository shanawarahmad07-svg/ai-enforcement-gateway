/**
 * Randomized parser and policy fuzzing for the pure functions on the request
 * path. No server, no database: it hammers the same validators the HTTP and MCP
 * adapters call, so a crash or an unexpected exception type is a real finding
 * rather than a test-harness artifact.
 *
 *   node scripts/fuzz-parsers.ts            # 5000 iterations, random seed
 *   node scripts/fuzz-parsers.ts 50000 1234 # iterations + seed
 *
 * Invariants:
 *   - JSON.parse either succeeds or throws SyntaxError. Nothing else.
 *   - validateSendEmailRequest throws only ValidationError, and an accepted
 *     request has a normalized, non-empty recipient list.
 *   - validatePermissionPayload throws only PermissionValidationError.
 *   - evaluateSendEmail always returns a decision object and never throws, for
 *     any permission string including lookalikes and injected Cedar text.
 *   - canonicalJson is order-independent and stable across a JSON round trip.
 *
 * A failing input is written to evidence/fuzz-failure.json with the seed and
 * iteration so it can be replayed. This is random fuzzing, not coverage-guided
 * fuzzing; the nightly CI job widens the iteration count.
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { ValidationError, validateSendEmailRequest } from '../src/validation.ts';
import { PermissionValidationError, validatePermissionPayload } from '../src/permissions/crypto.ts';
import { evaluateSendEmail } from '../src/policy/cedar.ts';
import { canonicalJson } from '../src/util/canonical.ts';
import type { TaskPermission } from '../src/types.ts';

const iterations = Number(process.argv[2] ?? 5_000);
const seed = Number(process.argv[3] ?? Date.now() >>> 0);
if (!Number.isInteger(iterations) || iterations < 1) {
  console.error('iterations must be a positive integer');
  process.exit(2);
}

let state = seed >>> 0;
function random(): number {
  // xorshift32 — deterministic for a given seed, good enough for corpus fuzzing.
  state ^= state << 13;
  state >>>= 0;
  state ^= state >> 17;
  state ^= state << 5;
  state >>>= 0;
  return state / 0x1_0000_0000;
}

function int(maxExclusive: number): number {
  return Math.floor(random() * maxExclusive);
}

function pick<T>(values: readonly T[]): T {
  return values[int(values.length)] as T;
}

const ALPHABET = [
  'a', 'Z', '0', '-', '_', '.', ':', ' ', '"', "'", '\\', '/', '{', '}', '[', ']',
  ',', '@', '\u0000', '\u0001', '\u001f', '\u007f', '\u2028', '\u2029', '\n', '\r',
  '\t', 'é', 'ж', '中', '😀', '\ud800', 'permit(principal, action, resource);',
];

function randomString(maxLength: number): string {
  const length = int(maxLength + 1);
  let out = '';
  for (let i = 0; i < length; i += 1) out += pick(ALPHABET);
  return out;
}

function randomValue(depth: number): unknown {
  const choice = int(depth >= 3 ? 4 : 8);
  switch (choice) {
    case 0:
      return null;
    case 1:
      return random() < 0.5;
    case 2:
      return random() < 0.5 ? int(2 ** 31) : -int(2 ** 31);
    case 3:
      return randomString(64);
    case 4:
    case 5: {
      const length = int(4);
      return Array.from({ length }, () => randomValue(depth + 1));
    }
    case 6:
      return { __proto__: null, constructor: randomString(8), prototype: randomValue(depth + 1) };
    default: {
      const length = int(4);
      const object: Record<string, unknown> = {};
      for (let i = 0; i < length; i += 1) object[randomString(12)] = randomValue(depth + 1);
      return object;
    }
  }
}

/** Produces a body-shaped input: valid JSON, malformed JSON, or raw junk. */
function randomBody(): string {
  switch (int(4)) {
    case 0:
      return randomString(64);
    case 1: {
      const raw = JSON.stringify(randomValue(0));
      // Duplicate-key and truncation variants of otherwise valid JSON.
      if (raw.startsWith('{') && raw.endsWith('}') && int(2) === 0) {
        return `{"a":1,"a":2,${raw.slice(1)}`;
      }
      return int(2) === 0 ? raw : raw.slice(0, int(raw.length + 1));
    }
    case 2:
      return `{"task_id":${JSON.stringify(randomString(20))},"permission_id":${JSON.stringify(
        randomString(40),
      )},"arguments":${JSON.stringify(randomValue(1))}}`;
    default:
      return JSON.stringify({
        to: randomValue(1),
        subject: randomValue(1),
        body: randomValue(1),
        reply_to: randomValue(1),
      });
  }
}

function reverseKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(reverseKeys);
  if (value !== null && typeof value === 'object') {
    const source = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(source).reverse()) out[key] = reverseKeys(source[key]);
    return out;
  }
  return value;
}

let failures = 0;

function fail(kind: string, input: unknown, error: unknown): void {
  failures += 1;
  const record = {
    kind,
    seed,
    iteration: iterationIndex,
    input,
    error: error instanceof Error ? { name: error.name, message: error.message } : String(error),
  };
  writeFileSync(join(process.cwd(), 'evidence', 'fuzz-failure.json'), JSON.stringify(record, null, 2), 'utf8');
  console.error(`FAIL ${kind} at iteration ${iterationIndex}: ${JSON.stringify(record.error)}`);
  console.error(`  replay: node scripts/fuzz-parsers.ts ${iterations} ${seed}`);
}

let iterationIndex = 0;
for (; iterationIndex < iterations; iterationIndex += 1) {
  const body = randomBody();

  // JSON.parse may only throw SyntaxError.
  let parsed: unknown;
  let parseFailed = false;
  try {
    parsed = JSON.parse(body);
  } catch (error) {
    parseFailed = true;
    if (!(error instanceof SyntaxError)) fail('json.parse', body, error);
  }
  if (!parseFailed) {
    try {
      const request = validateSendEmailRequest(parsed);
      if (request.args.to.length === 0) fail('validate.recipients', parsed, new Error('accepted an empty recipient list'));
    } catch (error) {
      if (!(error instanceof ValidationError)) fail('validate.sendEmail', parsed, error);
    }

    try {
      validatePermissionPayload(parsed);
    } catch (error) {
      if (!(error instanceof PermissionValidationError)) fail('validate.permission', parsed, error);
    }
  }

  // Cedar must decide, never throw, for any permission string.
  try {
    const outcome = evaluateSendEmail({
      org_id: 'org_fuzz',
      agent_id: 'agent_fuzz',
      task_id: 'task_fuzz',
      permission: randomString(40) as TaskPermission,
    });
    if (outcome.decision !== 'ALLOW' && outcome.decision !== 'BLOCK') {
      fail('cedar.decision', { permission: randomString(40) }, new Error('unexpected decision value'));
    }
  } catch (error) {
    fail('cedar.evaluation', { permission: randomString(40) }, error);
  }

  // Canonical JSON must be order-independent and round-trip stable.
  const structure = randomValue(0);
  try {
    const serialized = JSON.parse(JSON.stringify(structure)) as unknown;
    if (canonicalJson(serialized) !== canonicalJson(reverseKeys(serialized))) {
      fail('canonical.order', structure, new Error('canonical form depends on key order'));
    }
  } catch (error) {
    fail('canonical.json', structure, error);
  }

  if (failures > 0) break;
  if (iterationIndex > 0 && iterationIndex % 1_000 === 0) {
    console.log(`  ${iterationIndex} iterations, 0 failures`);
  }
}

console.log(`seed=${seed} iterations=${iterationIndex} failures=${failures}`);
if (failures > 0) process.exitCode = 1;
