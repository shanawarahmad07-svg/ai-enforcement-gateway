/**
 * Microbenchmark for the CPU-bound parts of the enforcement path.
 *
 * This is not an end-to-end benchmark: it deliberately excludes PGlite,
 * network and the Gmail mock so the numbers are comparable across runs and
 * machines. Run it with `npm run benchmark`; the JSON is written to
 * evidence/benchmark.json and a human summary to evidence/benchmark.txt.
 *
 * The workload is documented: 10k Cedar evaluations, 10k canonical
 * hash+serialization operations, 2k Ed25519 decision sign/verify pairs and 2k
 * permission signature verifications, after a warm-up.
 */
import { generateKeyPairSync, createPublicKey } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';

import { evaluateSendEmail } from '../src/policy/cedar.ts';
import { canonicalJson } from '../src/util/canonical.ts';
import { sha256Hex } from '../src/util/hash.ts';
import { createDecisionSigner, verifySignedDecision } from '../src/security/decisionSigning.ts';
import { buildPermissionPayload, issuePermission } from '../src/permissions/issuer.ts';
import { verifySignedPermission } from '../src/permissions/crypto.ts';

interface Stats {
  iterations: number;
  total_ms: number;
  mean_us: number;
  p50_us: number;
  p95_us: number;
  p99_us: number;
  max_us: number;
  ops_per_second: number;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const index = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[index]!;
}

function measure(iterations: number, operation: (iteration: number) => void): Stats {
  const samples: number[] = [];
  const totalStart = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    const start = performance.now();
    operation(i);
    samples.push((performance.now() - start) * 1000);
  }
  const totalMs = performance.now() - totalStart;
  const sorted = samples.slice().sort((a, b) => a - b);
  const meanUs = (totalMs * 1000) / iterations;
  return {
    iterations,
    total_ms: Number(totalMs.toFixed(3)),
    mean_us: Number(meanUs.toFixed(3)),
    p50_us: Number(percentile(sorted, 50).toFixed(3)),
    p95_us: Number(percentile(sorted, 95).toFixed(3)),
    p99_us: Number(percentile(sorted, 99).toFixed(3)),
    max_us: Number(sorted[sorted.length - 1]!.toFixed(3)),
    ops_per_second: Number((iterations / (totalMs / 1000)).toFixed(1)),
  };
}

const ids = {
  org_id: 'org_bench',
  agent_id: 'agent_bench',
  task_id: 'task_bench',
  permission: 'send_allowed' as const,
};

// Warm-up so the Cedar wasm module and V8 JIT are settled.
for (let i = 0; i < 500; i += 1) evaluateSendEmail(ids);

const cedar = measure(10_000, () => {
  evaluateSendEmail(ids);
});

const auditBody = {
  org_id: 'org_bench',
  agent_id: 'agent_bench',
  task_id: 'task_bench',
  tool_name: 'send_email',
  decision: 'ALLOW',
  reason_code: 'CEDAR_ALLOW',
  details: { transport: 'http', recipient_count: 1, stage: 'policy_evaluation' },
};
const hashing = measure(10_000, () => {
  sha256Hex(canonicalJson(auditBody));
});

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
const signer = createDecisionSigner(privatePem);
const decisionBody = {
  decision: 'ALLOW',
  authorized: true,
  executed: true,
  execution_status: 'EXECUTED',
  reason_code: 'EXECUTED',
};
// Warm-up.
signer.sign(decisionBody);
const signing = measure(2_000, () => {
  const signed = signer.sign(decisionBody);
  const check = verifySignedDecision(signed, publicPem, signer.keyId);
  if (!check.ok) throw new Error(`signature verification failed: ${check.reason}`);
});

const permission = issuePermission(
  buildPermissionPayload({
    org_id: 'org_bench',
    agent_id: 'agent_bench',
    task_id: 'task_bench',
    permission: 'send_allowed',
    key_id: 'kid_bench',
    expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000),
    max_uses: 10,
  }),
  privatePem,
);
const permissionKeys = new Map([['kid_bench', createPublicKey(publicPem)]]);
// Warm-up.
verifySignedPermission(permission, permissionKeys);
const permissionVerify = measure(2_000, () => {
  const check = verifySignedPermission(permission, permissionKeys);
  if (!check.ok) throw new Error(`permission verification failed: ${check.code}`);
});

const report = {
  generated_at: new Date().toISOString(),
  platform: `${process.platform} ${process.arch}`,
  node: process.version,
  workload:
    'CPU-bound enforcement path only; excludes PostgreSQL/PGlite, HTTP sockets and the Gmail mock.',
  results: {
    cedar_evaluation: cedar,
    audit_hash: hashing,
    decision_sign_and_verify: signing,
    permission_signature_verify: permissionVerify,
  },
};

mkdirSync('evidence', { recursive: true });
writeFileSync('evidence/benchmark.json', `${JSON.stringify(report, null, 2)}\n`);

const lines = [
  '# Enforcement-path microbenchmark',
  '',
  `Generated: ${report.generated_at}`,
  `Platform: ${report.platform}, Node ${report.node}`,
  `Workload: ${report.workload}`,
  '',
  '| Operation | Iterations | Mean µs | p50 µs | p95 µs | p99 µs | Max µs | ops/s |',
  '|---|---:|---:|---:|---:|---:|---:|---:|',
  ...Object.entries(report.results).map(
    ([name, stats]) =>
      `| ${name} | ${stats.iterations} | ${stats.mean_us} | ${stats.p50_us} | ${stats.p95_us} | ${stats.p99_us} | ${stats.max_us} | ${stats.ops_per_second} |`,
  ),
  '',
];
writeFileSync('evidence/benchmark.txt', lines.join('\n'));
process.stdout.write(lines.join('\n'));
