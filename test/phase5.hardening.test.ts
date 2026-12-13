import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID, generateKeyPairSync } from 'node:crypto';

import { loadConfig } from '../src/config.ts';
import { createDatabase, type Database } from '../src/db/database.ts';
import { withTenant } from '../src/db/tenant.ts';
import { AgentStore } from '../src/identity/agentStore.ts';
import { AdminStore } from '../src/identity/adminStore.ts';
import { generateToken, hashToken, parseToken } from '../src/identity/tokens.ts';
import { SqlAuditStore } from '../src/audit/store.ts';
import {
  auditExportIsFresh,
  exportAuditBatch,
  ExportReplayGuard,
  verifyAuditExportSignature,
} from '../src/audit/export.ts';
import { GmailClient } from '../src/downstream/gmailClient.ts';
import { HttpSecretsProvider } from '../src/security/secrets.ts';
import {
  clientIp,
  isSecureRequest,
} from '../src/security/requestTransport.ts';
import { startStack, sendRequest } from './fixtures.ts';

let db: Database;
let unitDir: string;

before(async () => {
  unitDir = await mkdtemp(join(tmpdir(), 'aeg-phase5-'));
  db = await createDatabase({ databaseUrl: null, pgliteDataDir: join(unitDir, 'db') });
});

after(async () => {
  if (db) await db.close();
  if (unitDir) await rm(unitDir, { recursive: true, force: true });
});

function prodEnv(overrides: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    APP_ENV: 'production',
    GMAIL_MOCK_TOKEN: 'g'.repeat(32),
    CREDENTIAL_PEPPER: 'p'.repeat(32),
    DATABASE_URL: 'postgres://user:pass@db.internal:5432/gateway',
    SECRETS_PROVIDER: 'file',
    SECRETS_DIR: './secrets',
    TRUST_PROXY_TLS_TERMINATION: 'true',
    TRUSTED_PROXY_CIDRS: '10.0.0.0/8',
    GATEWAY_HOST: '127.0.0.1',
    DECISION_SIGNING_KEY_PEM: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
    ...overrides,
  };
}

test('forwarded TLS trust and HSTS require a configured proxy range', () => {
  const base = loadConfig({
    APP_ENV: 'test',
    GMAIL_MOCK_TOKEN: 'g'.repeat(32),
    CREDENTIAL_PEPPER: 'p'.repeat(32),
    TRUST_PROXY_TLS_TERMINATION: 'true',
    TRUSTED_PROXY_CIDRS: '127.0.0.1/32,10.0.0.0/8',
  });
  const req = (remote: string, proto: string | undefined) =>
    ({
      socket: { remoteAddress: remote },
      headers: proto === undefined ? {} : { 'x-forwarded-proto': proto },
    }) as unknown as Parameters<typeof isSecureRequest>[0];

  assert.equal(isSecureRequest(req('127.0.0.1', 'https'), base), true);
  assert.equal(isSecureRequest(req('10.1.2.3', 'https'), base), true);
  assert.equal(isSecureRequest(req('127.0.0.1', 'http'), base), false);
  assert.equal(isSecureRequest(req('192.0.2.9', 'https'), base), false);
  assert.equal(isSecureRequest(req('192.0.2.9', undefined), base), false);

  // A TLS listener is secure regardless of forwarded headers.
  const tlsConfig = { ...base, tls: { certPath: 'c', keyPath: 'k', caPath: null, requireClientCertificate: false } };
  assert.equal(isSecureRequest(req('192.0.2.9', undefined), tlsConfig), true);

  // The effective client address is taken from the right of the proxy chain,
  // never from attacker-controlled entries further left.
  const forwarded = (remote: string, chain: string) =>
    ({
      socket: { remoteAddress: remote },
      headers: { 'x-forwarded-for': chain },
    }) as unknown as Parameters<typeof clientIp>[0];
  assert.equal(clientIp(forwarded('10.0.0.5', '203.0.113.9, 10.0.0.7'), base), '203.0.113.9');
  assert.equal(clientIp(forwarded('10.0.0.5', '198.51.100.4, 203.0.113.9'), base), '203.0.113.9');
  assert.equal(clientIp(forwarded('192.0.2.9', '203.0.113.9'), base), '192.0.2.9');
  assert.equal(
    clientIp(forwarded('10.0.0.5', '203.0.113.9'), { ...base, trustProxyTlsTermination: false }),
    '10.0.0.5',
  );
});

test('production rejects proxy TLS termination without a trusted proxy list', () => {
  assert.throws(
    () => loadConfig(prodEnv({ TRUSTED_PROXY_CIDRS: '' })),
    /TRUSTED_PROXY_CIDRS is required/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ TRUSTED_PROXY_CIDRS: 'not-an-ip' })),
    /invalid IP address or CIDR/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE: '0' })),
    /AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE must be positive/,
  );
  assert.doesNotThrow(() => loadConfig(prodEnv()));
});

test('bearer-carrying outbound calls never follow redirects', async () => {
  let targetHits = 0;
  const target = createHttpServer((_req, res) => {
    targetHits += 1;
    res.end('leaked');
  });
  await new Promise<void>((resolve) => target.listen(0, '127.0.0.1', () => resolve()));
  const targetAddress = target.address();
  assert.ok(targetAddress && typeof targetAddress === 'object');

  const redirect = createHttpServer((_req, res) => {
    res.statusCode = 302;
    res.setHeader('location', `http://127.0.0.1:${targetAddress.port}/collect`);
    res.end();
  });
  await new Promise<void>((resolve) => redirect.listen(0, '127.0.0.1', () => resolve()));
  const redirectAddress = redirect.address();
  assert.ok(redirectAddress && typeof redirectAddress === 'object');
  const baseUrl = `http://127.0.0.1:${redirectAddress.port}`;

  try {
    const gmail = new GmailClient(baseUrl, 'provider-token-'.repeat(2), 5_000);
    const sent = await gmail.send(
      { to: ['customer@example.com'], subject: 's', body: 'b' },
      'idem_redirect',
    );
    assert.equal(sent.status, 'UNKNOWN');
    assert.equal(sent.error_code, 'DOWNSTREAM_UNAVAILABLE');

    const looked = await gmail.lookup('idem_redirect');
    assert.equal(looked.found, null);

    const secrets = new HttpSecretsProvider(baseUrl, 'broker-token-'.repeat(2));
    await assert.rejects(() => secrets.get('CREDENTIAL_PEPPER'), /Secrets manager request failed/);

    assert.equal(targetHits, 0, 'the redirect target must never receive the bearer token');
  } finally {
    await new Promise<void>((resolve) => redirect.close(() => resolve()));
    await new Promise<void>((resolve) => target.close(() => resolve()));
  }
});

test('audit export batches carry a timestamp and nonce for replay detection', async () => {
  const secret = 'e'.repeat(40);
  const orgId = `org_export_replay_${randomUUID()}`;
  const audit = new SqlAuditStore(db);
  const append = (task: string): Promise<unknown> =>
    audit.append({
      org_id: orgId,
      agent_id: 'agent_export',
      task_id: task,
      ts: new Date().toISOString(),
      tool_name: 'send_email',
      action_type: 'tool_call',
      input_hash: 'c'.repeat(64),
      policy_id: 'policy',
      policy_version: '1',
      decision: 'ALLOW',
      reason_human: 'export replay probe',
      reason_code: 'EXPORT',
      risk_level: 'low',
      latency_ms: 1,
      policy_latency_ms: 0,
      execution_status: 'PENDING',
      approval_id: null,
      event_type: 'decision',
      decision_event_id: null,
      details: {},
    });

  await append('task_1');
  const received: Array<{ body: string; signature: string }> = [];
  const receiver = createHttpServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      body += chunk;
    });
    req.on('end', () => {
      received.push({ body, signature: String(req.headers['x-aeg-signature'] ?? '') });
      res.end('{}');
    });
  });
  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', () => resolve()));
  const address = receiver.address();
  assert.ok(address && typeof address === 'object');
  try {
    const url = `http://127.0.0.1:${address.port}/audit`;
    const first = await exportAuditBatch(db, { orgId, url, secret });
    assert.equal(first.exported, 1);
    const payload = JSON.parse(received[0]!.body) as Record<string, unknown>;
    assert.equal(typeof payload.generated_at, 'string');
    assert.equal(typeof payload.nonce, 'string');
    assert.ok((payload.nonce as string).length >= 16);
    assert.equal(verifyAuditExportSignature(payload, received[0]!.signature, secret), true);
    assert.equal(auditExportIsFresh(payload, 300), true);
    assert.equal(auditExportIsFresh(payload, 0, new Date(Date.now() + 10 * 60 * 1000)), false);

    const guard = new ExportReplayGuard(300);
    assert.deepEqual(guard.check(payload), { ok: true });
    assert.deepEqual(guard.check(payload), { ok: false, reason: 'REPLAYED' });
    assert.deepEqual(
      guard.check({ ...payload, generated_at: new Date(Date.now() - 3_600_000).toISOString() }),
      { ok: false, reason: 'STALE' },
    );

    await append('task_2');
    const second = await exportAuditBatch(db, { orgId, url, secret });
    assert.equal(second.exported, 1);
    const secondPayload = JSON.parse(received[1]!.body) as Record<string, unknown>;
    assert.notEqual(secondPayload.nonce, payload.nonce);
    assert.deepEqual(guard.check(secondPayload), { ok: true });
  } finally {
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  }
});

test('row-level security confines a tenant-scoped role even with a cross-org predicate', async () => {
  // PGlite connects as a superuser, and PostgreSQL superusers bypass RLS. The
  // production runbook requires a non-superuser application role; this test
  // creates one to prove the policies themselves work.
  await db.exec(`
    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aeg_rls_test') THEN
        CREATE ROLE aeg_rls_test NOLOGIN;
      END IF;
    END $$;
  `);
  await db.exec(`GRANT USAGE ON SCHEMA public TO aeg_rls_test`);
  await db.exec(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO aeg_rls_test`);

  const orgA = `org_rls_a_${randomUUID()}`;
  const orgB = `org_rls_b_${randomUUID()}`;
  const insert = (orgId: string): Promise<unknown> =>
    db.query(
      `INSERT INTO permission_records (
         permission_id, org_id, agent_id, task_id, permission, actions, payload,
         signature, key_id, issuer, nonce, issued_at, expires_at, max_uses
       ) VALUES (gen_random_uuid(),$1,'agent_rls','task_rls','send_allowed','[]'::jsonb,'{}'::jsonb,
         'sig','key','issuer',gen_random_uuid()::text,now(),now() + interval '1 hour',1)`,
      [orgId],
    );
  await insert(orgA);
  await insert(orgB);

  const scoped = await db.transaction(async (query) => {
    await query(`SET LOCAL ROLE aeg_rls_test`);
    await query(`SELECT set_config('aeg.tenant_id', $1, true)`, [orgA]);
    return query(`SELECT DISTINCT org_id FROM permission_records`);
  });
  assert.deepEqual(
    scoped.map((row) => String(row.org_id)),
    [orgA],
  );

  await assert.rejects(
    () =>
      db.transaction(async (query) => {
        await query(`SET LOCAL ROLE aeg_rls_test`);
        await query(`SELECT set_config('aeg.tenant_id', $1, true)`, [orgA]);
        await query(
          `INSERT INTO permission_records (
             permission_id, org_id, agent_id, task_id, permission, actions, payload,
             signature, key_id, issuer, nonce, issued_at, expires_at, max_uses
           ) VALUES (gen_random_uuid(),$1,'agent_rls','task_rls','send_allowed','[]'::jsonb,'{}'::jsonb,
             'sig','key','issuer',gen_random_uuid()::text,now(),now() + interval '1 hour',1)`,
          [orgB],
        );
      }),
    /row-level security|violates/i,
  );

  // The helper used by the stores must also be capable of pinning the tenant;
  // as a superuser it cannot be proven here, but it must not error.
  const viaHelper = await withTenant(db, orgA, (query) =>
    query(`SELECT count(*)::int AS count FROM permission_records WHERE org_id = $1`, [orgA]),
  );
  assert.equal(Number(viaHelper[0]?.count), 1);
});

test('agent authentication failures are rate limited before they can write unbounded audit rows', async () => {
  const stack = await startStack({ env: { AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE: '2' } });
  try {
    const body = sendRequest('00000000-0000-4000-8000-000000000000', 'task_auth_limit');
    const first = await stack.call('send_email', body, { key: 'not-a-valid-token' });
    const second = await stack.call('send_email', body, { key: 'not-a-valid-token' });
    const third = await stack.call('send_email', body, { key: 'not-a-valid-token' });
    assert.equal(first.status, 401);
    assert.equal(second.status, 401);
    assert.equal(third.status, 429);
    const limited = (await third.json()) as { reason_code: string };
    assert.equal(limited.reason_code, 'AUTH_RATE_LIMITED');
  } finally {
    await stack.stop();
  }
});

test('an idempotent replay is recorded in the enforcement audit chain', async () => {
  const stack = await startStack();
  try {
    const signed = stack.issue({ task_id: 'task_replay_audit', permission: 'send_allowed', max_uses: 3 });
    const registered = await stack.register(signed);
    assert.ok(registered.status === 200 || registered.status === 201);
    const request = sendRequest(signed.payload.permission_id, 'task_replay_audit');
    const key = `idem_replay_audit_${randomUUID()}`;

    const first = await stack.call('send_email', request, { idempotencyKey: key });
    assert.equal(first.status, 200);
    const second = await stack.call('send_email', request, { idempotencyKey: key });
    assert.equal(second.status, 200);
    const replay = (await second.json()) as { idempotent_replay: boolean; replay_event_id: string | null };
    assert.equal(replay.idempotent_replay, true);
    assert.ok(replay.replay_event_id);

    const eventsResponse = await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=200');
    assert.equal(eventsResponse.status, 200);
    const events = (await eventsResponse.json()) as {
      events: Array<{ reason_code: string; details: Record<string, unknown>; event_id: string }>;
    };
    const replayEvent = events.events.find((event) => event.reason_code === 'IDEMPOTENT_REPLAY');
    assert.ok(replayEvent, 'replay must produce its own audit event');
    assert.equal(replayEvent.event_id, replay.replay_event_id);
    assert.equal(replayEvent.details.stage, 'idempotent_replay');
  } finally {
    await stack.stop();
  }
});

test('a revoked administrator credential cannot authenticate, including the bootstrap credential', async () => {
  const pepper = 'r'.repeat(40);
  const { token } = generateToken('adm', randomUUID());
  const admins = new AdminStore(db, pepper);
  await admins.bootstrap(token, ['*'], { orgId: null, expiresInSeconds: 3_600 });
  const parsed = parseToken('adm', token);
  assert.ok(parsed);

  const beforeRevoke = await admins.authenticate(token, new Date());
  assert.equal(beforeRevoke.ok, true);
  assert.equal(await admins.revokeCredential(parsed.credential_id), true);
  const afterRevoke = await admins.authenticate(token, new Date());
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.ok ? null : afterRevoke.code, 'ADMIN_CREDENTIAL_REVOKED');
});

test('a credential revoked mid-request is detected by the final activity check', async () => {
  const pepper = 's'.repeat(40);
  const { credential_id, token } = generateToken('aeg', randomUUID());
  const agents = new AgentStore(db, pepper);
  await agents.bootstrap([
    {
      agent_id: `agent_final_${randomUUID()}`,
      org_id: 'org_final',
      active: true,
      allowed_ips: [],
      credentials: [
        {
          credential_id,
          key_hash: hashToken(token, pepper),
          scopes: ['tools:send_email'],
          signing_public_key: null,
          expires_at: null,
        },
      ],
    },
  ]);
  const agentId = (await db.query(`SELECT agent_id FROM agent_credentials WHERE credential_id = $1`, [credential_id]))[0]
    ?.agent_id;
  assert.ok(agentId);
  assert.equal(await agents.isCredentialActive(credential_id), true);
  assert.equal(await agents.revokeCredential(String(agentId), credential_id), true);
  assert.equal(await agents.isCredentialActive(credential_id), false);
});
