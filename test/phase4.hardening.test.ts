import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer as createHttpServer } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID, createPublicKey, generateKeyPairSync } from 'node:crypto';
import forge from 'node-forge';

import type { GatewayConfig } from '../src/config.ts';
import { loadConfig } from '../src/config.ts';
import { createDatabase, type Database } from '../src/db/database.ts';
import { AgentStore } from '../src/identity/agentStore.ts';
import { AdminStore } from '../src/identity/adminStore.ts';
import { generateToken, hashToken } from '../src/identity/tokens.ts';
import { DatabaseRateLimiter } from '../src/security/rateLimit.ts';
import { SqlAdminAuditStore } from '../src/audit/adminStore.ts';
import { SqlAuditStore } from '../src/audit/store.ts';
import { exportAuditBatch, verifyAuditExportSignature } from '../src/audit/export.ts';
import { runRetention } from '../src/maintenance/retention.ts';
import { isIpAllowed } from '../src/security/ip.ts';
import { createGatewayHttpServer } from '../src/server/httpServer.ts';
import { generateIssuerKeyPair } from '../src/permissions/issuer.ts';
import { HttpSecretsProvider, loadGatewaySecrets } from '../src/security/secrets.ts';
import { HttpPermissionSigner, IssuerService } from '../src/issuer/service.ts';
import { signPermission, verifySignedPermissionWithResolver } from '../src/permissions/crypto.ts';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

let db: Database;
let unitDir: string;

before(async () => {
  unitDir = await mkdtemp(join(tmpdir(), 'aeg-phase4-'));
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
    TRUSTED_PROXY_CIDRS: '127.0.0.1/32',
    GATEWAY_HOST: '127.0.0.1',
    DECISION_SIGNING_KEY_PEM: generateKeyPairSync('ed25519')
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString(),
    ...overrides,
  };
}

test('the production profile rejects insecure configuration and accepts a complete one', () => {
  const valid = loadConfig(prodEnv());
  assert.equal(valid.production, true);
  assert.equal(valid.requireSignedAgentAuth, true);
  assert.equal(valid.requireCredentialExpiry, true);
  assert.equal(valid.rateLimitBackend, 'database');
  assert.equal(valid.adminBootstrapExpiresInSeconds, 3_600);

  assert.throws(() => loadConfig(prodEnv({ DATABASE_URL: '' })), /DATABASE_URL is required/);
  assert.throws(
    () => loadConfig(prodEnv({ DECISION_SIGNING_KEY_PEM: '' })),
    /DECISION_SIGNING_KEY/,
  );
  assert.throws(() => loadConfig(prodEnv({ SECRETS_PROVIDER: 'env' })), /SECRETS_PROVIDER=env/);
  assert.throws(
    () => loadConfig(prodEnv({ TRUST_PROXY_TLS_TERMINATION: 'false' })),
    /Production requires TLS/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ GATEWAY_HOST: '0.0.0.0' })),
    /loopback or a private address/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ GMAIL_MOCK_URL: 'http://gmail.example.com' })),
    /https unless the host is loopback or private/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ AGENT_AUTH_REQUIRE_SIGNED: 'false' })),
    /AGENT_AUTH_REQUIRE_SIGNED cannot be disabled/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ REQUIRE_CREDENTIAL_EXPIRY: 'false' })),
    /REQUIRE_CREDENTIAL_EXPIRY cannot be disabled/,
  );
  assert.throws(
    () => loadConfig(prodEnv({ RATE_LIMIT_BACKEND: 'memory' })),
    /RATE_LIMIT_BACKEND=memory is not allowed/,
  );
  assert.throws(() => loadConfig(prodEnv({ ADMIN_KEY: 'legacy' })), /ADMIN_KEY is no longer supported/);
  assert.throws(
    () =>
      loadConfig(
        prodEnv({
          ADMIN_BOOTSTRAP_TOKEN: `adm_${randomUUID()}_${'a'.repeat(64)}`,
          ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS: '7200',
        }),
      ),
    /must not exceed 1 hour in production/,
  );

  const development = loadConfig({
    APP_ENV: 'development',
    GMAIL_MOCK_TOKEN: 'g'.repeat(32),
    CREDENTIAL_PEPPER: 'p'.repeat(32),
  });
  assert.equal(development.production, false);
  assert.equal(development.rateLimitBackend, 'memory');
  assert.equal(development.requireSignedAgentAuth, false);
});

test('the HTTP secrets-provider contract loads required secrets without exposing their values', async () => {
  const values: Record<string, string> = {
    GMAIL_MOCK_TOKEN: `gmail-${randomUUID()}`,
    CREDENTIAL_PEPPER: `${randomUUID()}${randomUUID()}`,
  };
  const token = `secrets-${randomUUID()}`;
  const requests: string[] = [];
  const server = createHttpServer((req, res) => {
    const name = (req.url ?? '/').replace(/^\//, '');
    requests.push(name);
    if (req.headers.authorization !== `Bearer ${token}`) {
      res.statusCode = 401;
      res.end();
      return;
    }
    const value = values[name];
    if (value === undefined) {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.end(value);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  try {
    const provider = new HttpSecretsProvider(`http://127.0.0.1:${address.port}`, token);
    const secrets = await loadGatewaySecrets({} as NodeJS.ProcessEnv, provider);
    assert.equal(secrets.gmailCredential, values.GMAIL_MOCK_TOKEN);
    assert.equal(secrets.credentialPepper, values.CREDENTIAL_PEPPER);
    assert.equal(secrets.adminBootstrapToken, null);
    assert.equal(requests.includes('CREDENTIAL_PEPPER'), true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('bearer-carrying service endpoints reject cleartext to non-private hosts', () => {
  assert.throws(
    () => new HttpPermissionSigner('http://kms.example.com/sign', 't'.repeat(24)),
    /https unless the host is loopback or private/,
  );
  assert.doesNotThrow(() => new HttpPermissionSigner('https://kms.example.com/sign', 't'.repeat(24)));
  assert.doesNotThrow(() => new HttpPermissionSigner('http://127.0.0.1:1234/sign', 't'.repeat(24)));
  assert.throws(
    () => new HttpSecretsProvider('http://secrets.example.com', 't'.repeat(24)),
    /https unless the host is loopback or private/,
  );
  assert.doesNotThrow(() => new HttpSecretsProvider('http://127.0.0.1:4300', 't'.repeat(24)));
  assert.doesNotThrow(() => new HttpSecretsProvider('https://secrets.example.com', 't'.repeat(24)));
});

test('a rotating pepper verifies with the previous value and rehashes on success', async () => {
  const oldPepper = 'o'.repeat(40);
  const newPepper = 'n'.repeat(40);
  const { credential_id, token } = generateToken('aeg', randomUUID());
  const store = new AgentStore(db, oldPepper);
  await store.bootstrap([
    {
      agent_id: 'agent_rotate',
      org_id: 'org_rotate',
      active: true,
      allowed_ips: [],
      credentials: [
        {
          credential_id,
          key_hash: hashToken(token, oldPepper),
          scopes: ['tools:send_email'],
          signing_public_key: null,
          expires_at: null,
        },
      ],
    },
  ]);

  const rotated = new AgentStore(db, newPepper, oldPepper);
  const result = await rotated.authenticateBearer(token, '127.0.0.1', new Date());
  assert.equal(result.ok, true);
  const after = await db.query(`SELECT key_hash FROM agent_credentials WHERE credential_id = $1`, [credential_id]);
  assert.equal(String(after[0]?.key_hash), hashToken(token, newPepper));

  // The old pepper no longer authenticates once the row was rehashed.
  const stale = new AgentStore(db, oldPepper);
  const rejected = await stale.authenticateBearer(token, '127.0.0.1', new Date());
  assert.equal(rejected.ok, false);
});

test('administrator credentials also rotate peppers and expose their organization scope', async () => {
  const oldPepper = 'o'.repeat(40);
  const newPepper = 'q'.repeat(40);
  const { token } = generateToken('adm', randomUUID());
  const store = new AdminStore(db, oldPepper);
  await store.bootstrap(token, ['audit:read'], { orgId: 'org_tenant', expiresInSeconds: 3_600 });

  const rotated = new AdminStore(db, newPepper, oldPepper);
  const auth = await rotated.authenticate(token, new Date());
  assert.equal(auth.ok, true);
  assert.equal(auth.ok ? auth.principal.org_id : null, 'org_tenant');
  const row = await db.query(
    `SELECT key_hash FROM admin_credentials WHERE credential_id = $1`,
    [auth.ok ? auth.principal.credential_id : ''],
  );
  assert.equal(String(row[0]?.key_hash), hashToken(token, newPepper));
});

test('the database rate limiter shares one window across replicas', async () => {
  const first = new DatabaseRateLimiter(db);
  const second = new DatabaseRateLimiter(db);
  const now = Date.now();
  const key = `phase4:${randomUUID()}`;

  assert.equal((await first.consume(key, 2, 60_000, now)).allowed, true);
  assert.equal((await second.consume(key, 2, 60_000, now)).allowed, true);
  const denied = await first.consume(key, 2, 60_000, now);
  assert.equal(denied.allowed, false);
  assert.ok(denied.retryAfterSeconds >= 1);
  assert.equal(await second.isLimited(key, 2, now), true);

  // A fresh window resets the count for every replica.
  assert.equal((await second.consume(key, 2, 60_000, now + 61_000)).allowed, true);
});

test('the administrator audit chain is tamper-evident', async () => {
  const store = new SqlAdminAuditStore(db);
  const chain = `chain_${randomUUID()}`;
  const base = {
    chain_id: chain,
    org_id: 'org_audit',
    admin_id: 'admin_1',
    credential_id: randomUUID(),
    outcome: 'SUCCESS',
  };
  await store.append({ ...base, action: 'permission.register', target: 'p1', details: { n: 1 } });
  await store.append({ ...base, action: 'permission.revoke', target: 'p1', details: { n: 2 } });

  const ok = await store.verify(chain);
  assert.equal(ok.ok, true);
  assert.equal(ok.checked, 2);

  await db.query(`UPDATE admin_audit_events SET details = '{"n":99}'::jsonb WHERE chain_id = $1 AND seq = 1`, [
    chain,
  ]);
  const tampered = await store.verify(chain);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, 'EVENT_HASH_MISMATCH');
  assert.equal(tampered.first_bad_seq, 1);
});

test('retention removes derived records but never audit history', async () => {
  const now = new Date();
  const credential = randomUUID();
  await db.query(`INSERT INTO request_nonces (credential_id, nonce, expires_at) VALUES ($1,$2,$3)`, [
    credential,
    `nonce_${randomUUID()}`,
    new Date(now.getTime() - 30 * 60 * 60 * 1000).toISOString(),
  ]);
  await db.query(
    `INSERT INTO operations (
       operation_id, org_id, agent_id, task_id, permission_id, tool_name,
       idempotency_key, request_hash, status, created_at, updated_at
     ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'EXECUTED',$9,$9)`,
    [
      randomUUID(),
      'org_retention',
      'agent_retention',
      'task_retention',
      randomUUID(),
      'send_email',
      `idem_${randomUUID()}`,
      'a'.repeat(64),
      new Date(now.getTime() - 100 * 24 * 60 * 60 * 1000).toISOString(),
    ],
  );
  await db.query(`INSERT INTO rate_limit_buckets (key, count, reset_at) VALUES ($1, 1, $2)`, [
    `bucket_${randomUUID()}`,
    new Date(now.getTime() - 2 * 60 * 60 * 1000).toISOString(),
  ]);

  const audit = new SqlAuditStore(db);
  await audit.append({
    org_id: 'org_retention',
    agent_id: 'agent_retention',
    task_id: 'task_retention',
    ts: now.toISOString(),
    tool_name: 'send_email',
    action_type: 'tool_call',
    input_hash: 'b'.repeat(64),
    policy_id: 'policy',
    policy_version: '1',
    decision: 'BLOCK',
    reason_human: 'retention probe',
    reason_code: 'PROBE',
    risk_level: 'low',
    latency_ms: 1,
    policy_latency_ms: 0,
    execution_status: 'NOT_EXECUTED',
    approval_id: null,
    event_type: 'decision',
    decision_event_id: null,
    details: {},
  });

  const report = await runRetention(
    db,
    { nonceRetentionHours: 24, operationRetentionDays: 90, rateLimitRetentionMinutes: 60 },
    now,
  );
  assert.equal(report.request_nonces, 1);
  assert.equal(report.operations, 1);
  assert.equal(report.rate_limit_buckets, 1);

  const remaining = await db.query(`SELECT count(*)::int AS count FROM audit_events WHERE org_id = 'org_retention'`);
  assert.equal(Number(remaining[0]?.count), 1);
});

test('IPv6 exact addresses and CIDR ranges are enforced alongside IPv4', () => {
  assert.equal(isIpAllowed('2001:db8::1', []), true);
  assert.equal(isIpAllowed('2001:db8::1', ['2001:db8::/32']), true);
  assert.equal(isIpAllowed('2001:db9::1', ['2001:db8::/32']), false);
  assert.equal(isIpAllowed('2001:db8:0:1::1', ['2001:db8:0:1::/64']), true);
  assert.equal(isIpAllowed('::1', ['::1']), true);
  assert.equal(isIpAllowed('::2', ['::1']), false);
  assert.equal(isIpAllowed('2001:db8::1', ['::/0']), true);
  assert.equal(isIpAllowed('127.0.0.1', ['127.0.0.0/8']), true);
  assert.equal(isIpAllowed('10.0.0.1', ['127.0.0.0/8']), false);
});

test('a modified migration aborts startup instead of drifting', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'aeg-migrations-'));
  const dataDir = join(dir, 'pglite');
  const migration = join(dir, '001_test.sql');
  try {
    await writeFile(migration, 'CREATE TABLE drift_probe (id integer PRIMARY KEY);', 'utf8');
    const first = await createDatabase({ databaseUrl: null, pgliteDataDir: dataDir }, dir);
    await first.close();

    await writeFile(
      migration,
      'CREATE TABLE drift_probe (id integer PRIMARY KEY, extra text);',
      'utf8',
    );
    await assert.rejects(
      () => createDatabase({ databaseUrl: null, pgliteDataDir: dataDir }, dir),
      /has changed after it was applied/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('the remote signer interface produces verifiable signatures without local key material', async () => {
  const issuerKey = generateIssuerKeyPair('remote-signer-test');
  const token = `signer_${randomUUID()}`;
  const received: unknown[] = [];
  const server = createHttpServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      body += chunk;
    });
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${token}`) {
        res.statusCode = 401;
        res.end('{}');
        return;
      }
      const parsed = JSON.parse(body) as { payload: unknown };
      received.push(parsed.payload);
      const signature = signPermission(
        parsed.payload as Parameters<typeof signPermission>[0],
        issuerKey.private_key_pem,
      );
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ signature }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  try {
    const signer = new HttpPermissionSigner(`http://127.0.0.1:${address.port}/sign`, token);
    const issuer = new IssuerService({ signer, keyId: issuerKey.key_id, now: () => new Date() });
    const signed = await issuer.sign({
      org_id: 'org_remote',
      agent_id: 'agent_remote',
      task_id: 'task_remote',
      permission: 'send_allowed',
      expires_in_seconds: 600,
      max_uses: 1,
    });
    assert.equal(received.length, 1);
    const publicKey = createPublicKey({
      key: Buffer.from(issuerKey.public_key_base64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const verified = verifySignedPermissionWithResolver(signed, () => ({ ok: true, key: publicKey }));
    assert.equal(verified.ok, true);
    assert.equal(verified.ok ? verified.payload.org_id : null, 'org_remote');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('external audit export signs its payload and advances an idempotent checkpoint', async () => {
  const secret = 'e'.repeat(40);
  const orgId = `org_export_${randomUUID()}`;
  const audit = new SqlAuditStore(db);
  for (let index = 0; index < 2; index++) {
    await audit.append({
      org_id: orgId,
      agent_id: 'agent_export',
      task_id: `task_${index}`,
      ts: new Date().toISOString(),
      tool_name: 'send_email',
      action_type: 'tool_call',
      input_hash: 'c'.repeat(64),
      policy_id: 'policy',
      policy_version: '1',
      decision: 'ALLOW',
      reason_human: 'export probe',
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
  }

  const received: Array<{ body: string; signature: string }> = [];
  const receiver = createHttpServer((req, res) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      body += chunk;
    });
    req.on('end', () => {
      received.push({ body, signature: String(req.headers['x-aeg-signature'] ?? '') });
      res.statusCode = 200;
      res.end('{}');
    });
  });
  await new Promise<void>((resolve) => receiver.listen(0, '127.0.0.1', () => resolve()));
  const address = receiver.address();
  assert.ok(address && typeof address === 'object');
  try {
    const url = `http://127.0.0.1:${address.port}/audit`;
    const first = await exportAuditBatch(db, { orgId, url, secret });
    assert.equal(first.exported, 2);
    assert.equal(received.length, 1);
    const payload = JSON.parse(received[0]!.body) as unknown;
    assert.equal(verifyAuditExportSignature(payload, received[0]!.signature, secret), true);
    assert.equal(verifyAuditExportSignature(payload, received[0]!.signature, 'f'.repeat(40)), false);

    const second = await exportAuditBatch(db, { orgId, url, secret });
    assert.equal(second.exported, 0);
    assert.equal(second.checkpoint_seq, first.checkpoint_seq);
    assert.equal(received.length, 1);
  } finally {
    await new Promise<void>((resolve) => receiver.close(() => resolve()));
  }
});

function issuePair(ca: { cert: forge.pki.Certificate; key: forge.pki.rsa.PrivateKey }, serverAuth: boolean) {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = `0${Math.floor(Math.random() * 1e9)}`;
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const subject = [{ name: 'commonName', value: serverAuth ? '127.0.0.1' : 'gateway-client' }];
  cert.setSubject(subject);
  cert.setIssuer(ca.cert.subject.attributes);
  cert.setExtensions(
    serverAuth
      ? [
          { name: 'basicConstraints', cA: false },
          { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
          { name: 'extKeyUsage', serverAuth: true },
          { name: 'subjectAltName', altNames: [{ type: 7, ip: '127.0.0.1' }] },
        ]
      : [
          { name: 'basicConstraints', cA: false },
          { name: 'keyUsage', digitalSignature: true },
          { name: 'extKeyUsage', clientAuth: true },
        ],
  );
  cert.sign(ca.key, forge.md.sha256.create());
  return {
    certPem: forge.pki.certificateToPem(cert),
    keyPem: forge.pki.privateKeyToPem(keys.privateKey),
  };
}

function makeCa() {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date(Date.now() - 60_000);
  cert.validity.notAfter = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const subject = [{ name: 'commonName', value: 'AEG Test CA' }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { cert, key: keys.privateKey, pem: forge.pki.certificateToPem(cert) };
}

function get(port: number, options: { cert?: string; key?: string } = {}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        host: '127.0.0.1',
        port,
        path: '/healthz',
        method: 'GET',
        rejectUnauthorized: false,
        ...(options.cert === undefined ? {} : { cert: options.cert }),
        ...(options.key === undefined ? {} : { key: options.key }),
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk: string) => {
          body += chunk;
        });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('the TLS listener accepts a trusted client certificate and rejects a missing one when mTLS is required', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'aeg-tls-'));
  const ca = makeCa();
  const serverCert = issuePair(ca, true);
  const clientCert = issuePair(ca, false);
  const certPath = join(dir, 'server.crt');
  const keyPath = join(dir, 'server.key');
  const caPath = join(dir, 'ca.crt');
  await writeFile(certPath, serverCert.certPem, 'utf8');
  await writeFile(keyPath, serverCert.keyPem, 'utf8');
  await writeFile(caPath, ca.pem, 'utf8');

  const config = {
    tls: { certPath, keyPath, caPath, requireClientCertificate: true },
  } as GatewayConfig;
  const server = createGatewayHttpServer(config, (req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ path: req.url }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  try {
    await assert.rejects(() => get(address.port), /socket|handshake|ECONNRESET|alert/i);
    const accepted = await get(address.port, { cert: clientCert.certPem, key: clientCert.keyPem });
    assert.equal(accepted.status, 200);
    assert.match(accepted.body, /healthz/);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
    await rm(dir, { recursive: true, force: true });
  }
});

test('a tenant-scoped administrator is confined to its organization and cannot use global privileges', async () => {
  const stack = await startStack();
  try {
    const issue = await stack.adminJson('/v1/admin/admin-credentials', 'POST', {
      admin_id: 'admin_tenant',
      scopes: ['audit:read', 'issuer_keys:read'],
      org_id: 'org_test',
    });
    assert.equal(issue.status, 201);
    const issued = (await issue.json()) as { token: string };
    const scoped = (path: string): Promise<Response> =>
      fetch(`${stack.gateway.url}${path}`, { headers: { authorization: `Bearer ${issued.token}` } });

    const own = await scoped('/v1/admin/audit/events');
    assert.equal(own.status, 200);
    assert.equal(((await own.json()) as { org_id: string }).org_id, 'org_test');

    const other = await scoped('/v1/admin/audit/events?org_id=org_other');
    assert.equal(other.status, 403);
    assert.equal(((await other.json()) as { error: string }).error, 'FORBIDDEN');

    const globalOnly = await scoped('/v1/admin/issuer-keys');
    assert.equal(globalOnly.status, 403);
    assert.equal(((await globalOnly.json()) as { error: string }).error, 'GLOBAL_ADMIN_REQUIRED');

    const mutation = await fetch(`${stack.gateway.url}/v1/admin/agents`, {
      method: 'POST',
      headers: { authorization: `Bearer ${issued.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ agent_id: 'agent_tenant', org_id: 'org_test' }),
    });
    assert.equal(mutation.status, 403);

    // Issuance without an explicit TTL still receives the enforced default.
    const issuedAgent = await stack.adminJson('/v1/admin/agents/agent_test/credentials', 'POST', {
      scopes: ['tools:send_email'],
    });
    assert.equal(issuedAgent.status, 201);
    const created = (await issuedAgent.json()) as { credential_id: string };
    const list = await stack.admin('/v1/admin/agents/agent_test/credentials');
    const listed = (await list.json()) as {
      credentials: Array<{ credential_id: string; expires_at: string | null }>;
    };
    const credential = listed.credentials.find((entry) => entry.credential_id === created.credential_id);
    assert.ok(credential);
    assert.ok(credential.expires_at, 'credentials must receive a default expiry');
  } finally {
    await stack.stop();
  }
});

test('administrator mutations are recorded in a verifiable audit chain', async () => {
  const stack = await startStack();
  try {
    const list = await stack.admin('/v1/admin/admin-audit?org_id=org_test');
    assert.equal(list.status, 200);
    const listed = (await list.json()) as { chain_id: string; count: number };
    assert.equal(listed.chain_id, 'org_test');
    assert.ok(listed.count >= 1);

    const verify = await stack.admin('/v1/admin/admin-audit/verify?org_id=org_test');
    assert.equal(verify.status, 200);
    const report = (await verify.json()) as { ok: boolean; checked: number };
    assert.equal(report.ok, true);
    assert.ok(report.checked >= 1);
  } finally {
    await stack.stop();
  }
});

test('an ambiguous provider outcome is reconciled by lookup without sending twice', async () => {
  const stack: TestStack = await startStack({ gmailMode: 'accept_then_error' });
  try {
    const signed = stack.issue({ task_id: 'task_reconcile', permission: 'send_allowed', max_uses: 3 });
    const registered = await stack.register(signed);
    assert.ok(registered.status === 200 || registered.status === 201);

    const response = await stack.call(
      'send_email',
      sendRequest(signed.payload.permission_id, 'task_reconcile'),
      { idempotencyKey: 'idem_reconcile_001' },
    );
    assert.equal(response.status, 502);
    const body = (await response.json()) as {
      execution_status: string;
      operation_id: string;
      provider_message_id: string | null;
    };
    assert.equal(body.execution_status, 'UNKNOWN');
    assert.equal(body.provider_message_id, null);

    const before = await stack.stats();
    assert.equal(before.messages.length, 1);

    const reconcile = await stack.adminJson(
      `/v1/admin/operations/${body.operation_id}/reconcile?org_id=org_test`,
      'POST',
    );
    assert.equal(reconcile.status, 200);
    const result = (await reconcile.json()) as {
      execution_status: string;
      reconciled: boolean;
      provider_message_id: string | null;
    };
    assert.equal(result.reconciled, true);
    assert.equal(result.execution_status, 'EXECUTED');
    assert.ok(result.provider_message_id);

    const after = await stack.stats();
    assert.equal(after.messages.length, 1, 'reconciliation must not send a duplicate message');
  } finally {
    await stack.stop();
  }
});
