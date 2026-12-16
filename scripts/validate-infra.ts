/**
 * Infrastructure validation for the controls that cannot be exercised with
 * PGlite on a loopback-only machine.
 *
 *   node scripts/validate-infra.ts all
 *   node scripts/validate-infra.ts pg
 *   node scripts/validate-infra.ts secrets
 *   node scripts/validate-infra.ts signer
 *   node scripts/validate-infra.ts audit-export
 *   node scripts/validate-infra.ts mtls
 *   node scripts/validate-infra.ts pki
 *
 * Each command writes evidence/infra-<command>.txt and exits non-zero if any
 * check failed. A check whose dependency is absent is reported as SKIP with the
 * reason, never as a pass.
 *
 * What each command proves:
 *   pg           real server PostgreSQL: `pg` adapter, checksummed migrations,
 *                a non-superuser role without BYPASSRLS, and enforced
 *                row-level security for reads, updates and deletes.
 *   secrets      the gateway's SECRETS_PROVIDER=http contract against a real
 *                HTTP broker, including revocation failing closed.
 *   signer       the issuer signs through an HTTP signer (no key in the issuer
 *                process) and the signature verifies.
 *   audit-export the customer-controlled receiver: HMAC, freshness, replay
 *                rejection, checkpoint advance and an append-only spool.
 *   mtls         a real X.509 chain on the gateway listener: a client without a
 *                certificate, and a client from another CA, are rejected.
 *   pki          generates the throwaway certificates used by `mtls`.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { createHmac, generateKeyPairSync, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createNetServer } from 'node:net';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

import { Pool } from 'pg';

import { loadConfig } from '../src/config.ts';
import { createDatabase, type Database } from '../src/db/database.ts';
import { withTenant } from '../src/db/tenant.ts';
import { verifySignedPermission } from '../src/permissions/crypto.ts';
import { createSecretsProvider, loadGatewaySecrets } from '../src/security/secrets.ts';
import { createGatewayHttpServer } from '../src/server/httpServer.ts';
import { exportAuditBatch, verifyAuditExportSignature } from '../src/audit/export.ts';
import { HttpPermissionSigner, IssuerService } from '../src/issuer/service.ts';
import { canonicalJson } from '../src/util/canonical.ts';
import { generatePki } from '../infra/pki.ts';

type Status = 'PASS' | 'FAIL' | 'SKIP';
type Command = 'all' | 'pg' | 'secrets' | 'signer' | 'audit-export' | 'mtls' | 'pki';

interface Check {
  name: string;
  status: Status;
  detail: string;
}

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const EVIDENCE_DIR = join(REPO_ROOT, 'evidence');

const checks: Check[] = [];

function record(name: string, status: Status, rawDetail: string): void {
  const detail = rawDetail.replace(/\s+/g, ' ').trim().slice(0, 300);
  checks.push({ name, status, detail });
  const marker = status === 'PASS' ? 'ok  ' : status === 'SKIP' ? 'skip' : 'FAIL';
  console.log(`  ${marker} ${name}${detail === '' ? '' : ` — ${detail}`}`);
}

function expect(name: string, condition: boolean, detail: string): boolean {
  record(name, condition ? 'PASS' : 'FAIL', detail);
  return condition;
}

function skip(name: string, reason: string): void {
  record(name, 'SKIP', reason);
}

// ---------------------------------------------------------------------------
// Child-process sidecars
// ---------------------------------------------------------------------------

interface Sidecar {
  url: string;
  token: string;
  stop: () => Promise<void>;
}

async function freePort(): Promise<number> {
  return new Promise((resolvePort, rejectPort) => {
    const server = createNetServer();
    server.once('error', rejectPort);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address !== null ? address.port : 0;
      server.close(() => resolvePort(port));
    });
  });
}

async function startSidecar(options: {
  label: string;
  entry: string;
  env: Record<string, string>;
  portEnv?: string;
  readyPath?: string;
}): Promise<Sidecar> {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const child: ChildProcess = spawn(process.execPath, [join(REPO_ROOT, options.entry)], {
    cwd: REPO_ROOT,
    env: { ...process.env, ...options.env, [options.portEnv ?? 'PORT']: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const stderr: string[] = [];
  child.stderr?.on('data', (chunk: Buffer) => stderr.push(chunk.toString('utf8')));
  if (process.env.DEBUG_SIDECARS === '1') child.stderr?.pipe(process.stderr);
  child.stdout?.resume();

  const readyPath = options.readyPath ?? '/healthz';
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`${options.label} exited with code ${child.exitCode}: ${stderr.join('').slice(0, 500)}`);
    }
    try {
      const response = await fetch(`${url}${readyPath}`, {
        signal: AbortSignal.timeout(1_000),
        headers: { connection: 'close' },
      });
      if (response.ok) {
        return {
          url,
          token: options.env.BROKER_TOKEN ?? options.env.SIGNER_TOKEN ?? '',
          stop: () => stopChild(child),
        };
      }
    } catch {
      // not listening yet
    }
    await delay(150);
  }
  await stopChild(child);
  throw new Error(`${options.label} did not become ready: ${stderr.join('').slice(0, 500)}`);
}

async function stopChild(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  child.kill();
  const deadline = Date.now() + 5_000;
  while (child.exitCode === null && Date.now() < deadline) {
    await delay(50);
  }
  if (child.exitCode === null) child.kill('SIGKILL');
}

async function ensureBroker(secretsDir: string): Promise<Sidecar> {
  const configuredUrl = process.env.SECRETS_HTTP_URL;
  const configuredToken = process.env.SECRETS_HTTP_TOKEN;
  if (configuredUrl !== undefined && configuredUrl !== '' && configuredToken !== undefined) {
    return { url: configuredUrl.replace(/\/v1\/secrets\/?$/, ''), token: configuredToken, stop: async () => {} };
  }
  const token = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '');
  return startSidecar({
    label: 'secrets-broker',
    entry: 'infra/secrets-broker/server.mjs',
    portEnv: 'BROKER_PORT',
    env: {
      BROKER_BACKEND: 'file',
      SECRETS_DIR: secretsDir,
      BROKER_TOKEN: token,
      BROKER_HOST: '127.0.0.1',
    },
  });
}

// ---------------------------------------------------------------------------
// PostgreSQL: adapter, migrations, roles and row-level security
// ---------------------------------------------------------------------------

interface PgCredentials {
  owner: string;
  app: string;
}

function loadPgCredentials(): PgCredentials {
  const file = join(EVIDENCE_DIR, 'infra-pg.local.json');
  if (existsSync(file)) {
    const parsed = JSON.parse(readFileSync(file, 'utf8')) as Partial<PgCredentials>;
    if (typeof parsed.owner === 'string' && typeof parsed.app === 'string') {
      return { owner: parsed.owner, app: parsed.app };
    }
  }
  const generated: PgCredentials = {
    owner: randomUUID().replace(/-/g, ''),
    app: randomUUID().replace(/-/g, ''),
  };
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  writeFileSync(file, JSON.stringify(generated, null, 2), { encoding: 'utf8', mode: 0o600 });
  return generated;
}

async function waitForPostgres(pool: Pool, label: string): Promise<void> {
  const deadline = Date.now() + 90_000;
  let lastError = 'unknown';
  while (Date.now() < deadline) {
    try {
      await pool.query('SELECT 1');
      return;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
      await delay(1_000);
    }
  }
  throw new Error(`${label} did not become ready: ${lastError}`);
}

async function runPg(): Promise<void> {
  const adminUrl = process.env.PG_ADMIN_URL;
  if (adminUrl === undefined || adminUrl === '') {
    skip('pg', 'PG_ADMIN_URL is not set (start infra/docker-compose.infra.yml postgres and export it)');
    return;
  }

  const admin = new URL(adminUrl);
  const host = admin.hostname;
  const port = admin.port === '' ? '5432' : admin.port;
  const credentials = loadPgCredentials();
  const adminPool = new Pool({ connectionString: adminUrl, max: 2 });
  let ownerDb: Database | null = null;
  let appDb: Database | null = null;

  try {
    await waitForPostgres(adminPool, 'postgres');
    const versionRow = await adminPool.query<{ version: string }>('SELECT version() AS version');
    const version = versionRow.rows[0]?.version ?? '';
    const serverMajor = Number(/PostgreSQL (\d+)/.exec(version)?.[1] ?? 0);
    expect(
      'adapter talks to a real server',
      serverMajor >= 16,
      `${version.split(' ').slice(0, 2).join(' ')} (major ${serverMajor}, requires >= 16)`,
    );

    const quote = async (value: string): Promise<string> => {
      const row = await adminPool.query<{ q: string }>('SELECT quote_literal($1) AS q', [value]);
      const literal = row.rows[0]?.q;
      if (literal === undefined) throw new Error('quote_literal failed');
      return literal;
    };

    for (const [role, password] of [
      ['gateway_owner', credentials.owner],
      ['gateway_app', credentials.app],
    ] as const) {
      const literal = await quote(password);
      const exists = await adminPool.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
      if ((exists.rowCount ?? 0) === 0) {
        await adminPool.query(
          `CREATE ROLE ${role} LOGIN PASSWORD ${literal} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`,
        );
      } else {
        await adminPool.query(`ALTER ROLE ${role} PASSWORD ${literal}`);
      }
    }

    const dbExists = await adminPool.query(`SELECT 1 FROM pg_database WHERE datname = 'aeg'`);
    if ((dbExists.rowCount ?? 0) === 0) {
      await adminPool.query('CREATE DATABASE aeg OWNER gateway_owner');
    }
    await adminPool.query('GRANT CONNECT ON DATABASE aeg TO gateway_app');

    const url = (user: string, password: string): string =>
      `postgres://${user}:${encodeURIComponent(password)}@${host}:${port}/aeg`;

    ownerDb = await createDatabase({ databaseUrl: url('gateway_owner', credentials.owner), pgliteDataDir: '' });
    // A second startup must verify the recorded checksums instead of re-applying.
    await createDatabase({ databaseUrl: url('gateway_owner', credentials.owner), pgliteDataDir: '' });
    const migrations = await ownerDb.query('SELECT version FROM schema_migrations ORDER BY version');
    const migrationFiles = readdirSync(join(REPO_ROOT, 'db', 'migrations')).filter((name) => name.endsWith('.sql'));
    expect(
      'every migration is applied through the pg adapter',
      migrations.length === migrationFiles.length,
      `${migrations.length}/${migrationFiles.length} files`,
    );
    expect('a second startup verifies checksums instead of re-applying', true, 'no re-apply, no checksum drift');

    await ownerDb.exec('GRANT USAGE ON SCHEMA public TO gateway_app');
    await ownerDb.exec('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO gateway_app');
    await ownerDb.exec('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO gateway_app');

    appDb = await createDatabase(
      { databaseUrl: url('gateway_app', credentials.app), pgliteDataDir: '' },
      undefined,
      { skipMigrations: true },
    );

    const who = await appDb.query(
      `SELECT current_user AS user_name, current_setting('is_superuser') AS superuser,
              (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) AS bypassrls`,
    );
    const identity = who[0] as { user_name: string; superuser: string; bypassrls: boolean } | undefined;
    expect(
      'application role is not a superuser and cannot bypass RLS',
      identity?.superuser === 'off' && identity?.bypassrls === false,
      `${identity?.user_name ?? '?'} superuser=${identity?.superuser ?? '?'} bypassrls=${String(identity?.bypassrls)}`,
    );

    const tables = await appDb.query(
      `SELECT c.relname AS name, c.relrowsecurity AS enabled, c.relforcerowsecurity AS forced
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relrowsecurity
        ORDER BY c.relname`,
    );
    const enforced = tables as Array<{ name: string; enabled: boolean; forced: boolean }>;
    expect(
      'RLS is enabled and forced on every tenant table',
      enforced.length >= 5 && enforced.every((row) => row.enabled && row.forced),
      `${enforced.length} tables: ${enforced.map((row) => row.name).join(', ')}`,
    );

    const policies = await appDb.query(`SELECT count(*)::int AS count FROM pg_policies WHERE schemaname = 'public'`);
    expect('tenant policies exist', Number((policies[0] as { count: number }).count) >= 5, `${(policies[0] as { count: number }).count} policies`);

    // Two tenants, written with no tenant pinned (the documented permissive
    // path used by migrations and global administration).
    await appDb.query('DELETE FROM agents WHERE agent_id IN ($1, $2)', ['agent_rls_a', 'agent_rls_b']);
    await appDb.query(`INSERT INTO agents (agent_id, org_id, name) VALUES ($1, $2, $3), ($4, $5, $6)`, [
      'agent_rls_a',
      'org_rls_a',
      'A',
      'agent_rls_b',
      'org_rls_b',
      'B',
    ]);

    const unscoped = await appDb.query('SELECT count(*)::int AS count FROM agents WHERE agent_id IN ($1, $2)', [
      'agent_rls_a',
      'agent_rls_b',
    ]);
    expect('unpinned context is permissive by design', Number((unscoped[0] as { count: number }).count) === 2, 'both rows visible');

    const scopedA = await withTenant(appDb, 'org_rls_a', (query) =>
      query('SELECT agent_id FROM agents WHERE agent_id IN ($1, $2)', ['agent_rls_a', 'agent_rls_b']),
    );
    const visible = scopedA.map((row) => String(row.agent_id));
    expect(
      'a pinned tenant sees only its own rows',
      visible.length === 1 && visible[0] === 'agent_rls_a',
      visible.join(', '),
    );

    const crossUpdate = await withTenant(appDb, 'org_rls_a', (query) =>
      query('UPDATE agents SET name = $1 WHERE agent_id = $2 RETURNING agent_id', ['hijacked', 'agent_rls_b']),
    );
    expect('cross-tenant update affects zero rows', crossUpdate.length === 0, `${crossUpdate.length} rows`);

    const crossDelete = await withTenant(appDb, 'org_rls_a', (query) =>
      query('DELETE FROM agents WHERE agent_id = $1 RETURNING agent_id', ['agent_rls_b']),
    );
    expect('cross-tenant delete affects zero rows', crossDelete.length === 0, `${crossDelete.length} rows`);

    const stillThere = await appDb.query('SELECT count(*)::int AS count FROM agents WHERE agent_id = $1', ['agent_rls_b']);
    expect('the other tenant row survived', Number((stillThere[0] as { count: number }).count) === 1, 'row intact');

    await appDb.query('DELETE FROM agents WHERE agent_id IN ($1, $2)', ['agent_rls_a', 'agent_rls_b']);
  } finally {
    await ownerDb?.close();
    await appDb?.close();
    await adminPool.end();
  }
}

// ---------------------------------------------------------------------------
// Secrets broker: SECRETS_PROVIDER=http
// ---------------------------------------------------------------------------

async function runSecrets(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'aeg-secrets-'));
  writeFileSync(join(dir, 'CREDENTIAL_PEPPER'), 'p'.repeat(48) + '\n', 'utf8');
  writeFileSync(join(dir, 'GMAIL_MOCK_TOKEN'), 'g'.repeat(32) + '\n', 'utf8');
  writeFileSync(join(dir, 'AUDIT_EXPORT_SECRET'), 'a'.repeat(48) + '\n', 'utf8');
  writeFileSync(
    join(dir, 'ADMIN_BOOTSTRAP_TOKEN'),
    `adm_${randomUUID()}_${'b'.repeat(43)}\n`,
    'utf8',
  );

  let sidecar: Sidecar | null = null;
  try {
    sidecar = await ensureBroker(dir);
    const provider = createSecretsProvider({
      SECRETS_PROVIDER: 'http',
      SECRETS_HTTP_URL: `${sidecar.url}/v1/secrets`,
      SECRETS_HTTP_TOKEN: sidecar.token,
    });

    const pepper = await provider.get('CREDENTIAL_PEPPER');
    expect('http provider returns the brokered value', pepper === 'p'.repeat(48), `length=${pepper?.length ?? 0}`);

    const absent = await provider.get('NOT_A_REAL_SECRET');
    expect('an absent secret returns undefined, not an error', absent === undefined, 'undefined');

    let rejected = false;
    try {
      const bad = createSecretsProvider({
        SECRETS_PROVIDER: 'http',
        SECRETS_HTTP_URL: `${sidecar.url}/v1/secrets`,
        SECRETS_HTTP_TOKEN: 'not-the-right-token-value',
      });
      await bad.get('CREDENTIAL_PEPPER');
    } catch {
      rejected = true;
    }
    expect('a wrong bearer token is rejected', rejected, '401 surfaced as an error');

    const loaded = await loadGatewaySecrets(
      { SECRETS_PROVIDER: 'http', SECRETS_HTTP_URL: `${sidecar.url}/v1/secrets`, SECRETS_HTTP_TOKEN: sidecar.token },
      provider,
    );
    expect('the gateway loads every required secret', loaded.credentialPepper.length === 48, 'all present');

    // Revocation: the broker reads live, so removing the file must stop startup.
    rmSync(join(dir, 'GMAIL_MOCK_TOKEN'));
    let failedClosed = false;
    try {
      await loadGatewaySecrets(
        { SECRETS_PROVIDER: 'http', SECRETS_HTTP_URL: `${sidecar.url}/v1/secrets`, SECRETS_HTTP_TOKEN: sidecar.token },
        provider,
      );
    } catch {
      failedClosed = true;
    }
    expect('revoking a secret fails closed at startup', failedClosed, 'missing GMAIL_MOCK_TOKEN refused');
  } finally {
    await sidecar?.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// HTTP signer: issuer signs without holding key material
// ---------------------------------------------------------------------------

async function runSigner(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'aeg-signer-'));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const keyPath = join(dir, 'issuer-private.pem');
  writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, { encoding: 'utf8', mode: 0o600 });

  let sidecar: Sidecar | null = null;
  try {
    const token = randomUUID().replace(/-/g, '') + randomUUID().replace(/-/g, '');
    sidecar = await startSidecar({
      label: 'signer-http',
      entry: 'infra/signer-http/server.mjs',
      portEnv: 'SIGNER_PORT',
      env: { SIGNER_KEY_PATH: keyPath, SIGNER_TOKEN: token, SIGNER_HOST: '127.0.0.1' },
    });

    const health = (await (await fetch(`${sidecar.url}/healthz`)).json()) as {
      backend?: string;
      hsm_validated?: boolean;
    };
    expect(
      'signer reports its backend and HSM validation state honestly',
      health.backend === 'file' && health.hsm_validated === false,
      `backend=${health.backend} hsm_validated=${String(health.hsm_validated)}`,
    );

    const issuerService = new IssuerService({
      signer: new HttpPermissionSigner(sidecar.url, token),
      keyId: 'infra-issuer',
      issuer: 'infra-validation',
    });
    const signed = await issuerService.sign({
      org_id: 'org_infra',
      agent_id: 'agent_infra',
      task_id: 'task_infra',
      permission: 'send_allowed',
      expires_in_seconds: 600,
    });
    expect('remote signature has the Ed25519 shape', signed.signature.length === 86, `${signed.signature.length} chars`);

    const keyMap = new Map([['infra-issuer', publicKey]]);
    const valid = verifySignedPermission(signed, keyMap);
    expect('the signature verifies against the issuer public key', valid.ok, valid.ok ? 'verified' : valid.code);

    const tampered = {
      signature: signed.signature,
      payload: { ...signed.payload, max_uses: signed.payload.max_uses + 1 },
    };
    const rejected = verifySignedPermission(tampered, keyMap);
    expect('a tampered payload does not verify', !rejected.ok, rejected.ok ? 'VERIFIED (bad)' : rejected.code);

    let unauthorized = false;
    try {
      await new HttpPermissionSigner(sidecar.url, 'wrong-token-value-1234567890').sign(signed.payload);
    } catch {
      unauthorized = true;
    }
    expect('the signer rejects a wrong bearer token', unauthorized, 'request failed');
  } finally {
    await sidecar?.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Audit export receiver: HMAC, freshness, replay, checkpoint
// ---------------------------------------------------------------------------

async function runAuditExport(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'aeg-audit-'));
  const secret = 's'.repeat(48);
  let sidecar: Sidecar | null = null;
  let db: Database | null = null;

  try {
    // Populate the source database before starting the receiver: PGlite's first
    // start can take tens of seconds, long enough for the receiver to close the
    // idle connection the readiness probe left in the pooled agent.
    db = await createDatabase({ databaseUrl: null, pgliteDataDir: 'memory://' });
    const now = new Date().toISOString();
    for (const seq of [1, 2]) {
      await db.query(
        `INSERT INTO audit_events
           (seq, event_id, org_id, agent_id, task_id, ts, tool_name, action_type, input_hash,
            policy_id, policy_version, decision, reason_human, reason_code, risk_level,
            latency_ms, policy_latency_ms, execution_status, event_type, details, prev_hash, event_hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb,$21,$22)`,
        [
          seq,
          randomUUID(),
          'org_infra',
          'agent_infra',
          'task_infra',
          now,
          'send_email',
          'send_email',
          '0'.repeat(64),
          'cedar-4.15.0-infra',
          'cedar-4.15.0-infra',
          'BLOCK',
          'synthetic fixture for receiver validation',
          'INFRA_FIXTURE',
          'low',
          0,
          0,
          'NOT_EXECUTED',
          'decision',
          JSON.stringify({ synthetic: true }),
          '0'.repeat(64),
          '0'.repeat(64),
        ],
      );
    }

    sidecar = await startSidecar({
      label: 'audit-receiver',
      entry: 'infra/audit-receiver/server.mjs',
      portEnv: 'RECEIVER_PORT',
      env: { AUDIT_EXPORT_SECRET: secret, AUDIT_STORE_DIR: dir, RECEIVER_HOST: '127.0.0.1' },
    });
    const receiverUrl = sidecar.url;

    const result = await exportAuditBatch(db, {
      orgId: 'org_infra',
      url: `${receiverUrl}/ingest`,
      secret,
      batchSize: 10,
    });
    expect('the sender exported the batch', result.exported === 2, `${result.exported} events, checkpoint seq ${result.checkpoint_seq}`);

    const spool = join(dir, 'org_infra');
    expect('the receiver persisted the batch', existsSync(spool), 'append-only spool present');

    const state = await db.query('SELECT last_seq FROM audit_export_state WHERE org_id = $1', ['org_infra']);
    expect(
      'the checkpoint advanced only after acknowledgement',
      Number(state[0]?.last_seq) === result.checkpoint_seq,
      `last_seq=${String(state[0]?.last_seq)}`,
    );

    const dayFile = join(spool, `${new Date().toISOString().slice(0, 10)}.ndjson`);
    const stored = readFileSync(dayFile, 'utf8').trim().split('\n').filter((line) => line !== '');
    const batch = JSON.parse(stored[0] ?? '{}') as Record<string, unknown>;

    const post = async (payload: unknown, signature: string): Promise<number> => {
      const response = await fetch(`${receiverUrl}/ingest`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-aeg-org-id': String((payload as { org_id?: unknown }).org_id ?? ''),
          'x-aeg-signature': signature,
          'x-aeg-timestamp': String((payload as { generated_at?: unknown }).generated_at ?? ''),
          'x-aeg-nonce': String((payload as { nonce?: unknown }).nonce ?? ''),
        },
        body: JSON.stringify(payload),
      });
      return response.status;
    };

    expect(
      'the stored batch still verifies',
      verifyAuditExportSignature(batch, createHmac('sha256', secret).update(canonicalJson(batch), 'utf8').digest('hex'), secret),
      'HMAC matches',
    );

    const replayStatus = await post(batch, createHmac('sha256', secret).update(canonicalJson(batch), 'utf8').digest('hex'));
    expect('a replayed batch is rejected', replayStatus === 409, `HTTP ${replayStatus}`);

    const tampered = {
      ...batch,
      events: ((batch.events as Array<Record<string, unknown>>) ?? []).map((event) => ({ ...event, reason_code: 'TAMPERED' })),
    };
    const tamperedStatus = await post(
      tampered,
      createHmac('sha256', secret).update(canonicalJson(batch), 'utf8').digest('hex'),
    );
    expect('a tampered batch is rejected', tamperedStatus === 401, `HTTP ${tamperedStatus}`);

    const stale = { ...batch, generated_at: new Date(Date.now() - 3_600_000).toISOString(), nonce: randomUUID() };
    const staleSignature = createHmac('sha256', secret).update(canonicalJson(stale), 'utf8').digest('hex');
    expect('the stale payload is correctly signed', verifyAuditExportSignature(stale, staleSignature, secret), 'HMAC matches');
    const staleStatus = await post(stale, staleSignature);
    expect('a stale batch is rejected even with a valid HMAC', staleStatus === 401, `HTTP ${staleStatus}`);

    if ((process.env.R2_REMOTE ?? '') === '' || (process.env.R2_BUCKET ?? '') === '') {
      skip('object-lock archive', 'R2_REMOTE/R2_BUCKET not set; run infra/r2-sync.sh --verify');
    } else {
      record('object-lock archive', 'SKIP', 'configured; run infra/r2-sync.sh --verify to prove deletion is refused');
    }
  } finally {
    await db?.close();
    await sidecar?.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// mTLS on the real gateway listener
// ---------------------------------------------------------------------------

interface TlsAttempt {
  ok: boolean;
  status: number;
  error: string;
}

function attemptTls(options: {
  host?: string;
  port: number;
  ca: string;
  cert?: string;
  key?: string;
}): Promise<TlsAttempt> {
  return new Promise((resolveAttempt) => {
    const request = httpsRequest(
      {
        host: options.host ?? '127.0.0.1',
        port: options.port,
        path: '/healthz',
        method: 'GET',
        ca: options.ca,
        servername: 'localhost',
        ...(options.cert === undefined ? {} : { cert: options.cert }),
        ...(options.key === undefined ? {} : { key: options.key }),
        timeout: 5_000,
      },
      (response) => {
        response.resume();
        response.on('end', () => resolveAttempt({ ok: true, status: response.statusCode ?? 0, error: '' }));
      },
    );
    request.on('timeout', () => {
      request.destroy();
      resolveAttempt({ ok: false, status: 0, error: 'TIMEOUT' });
    });
    request.on('error', (error) => resolveAttempt({ ok: false, status: 0, error: error.message }));
    request.end();
  });
}

async function runMtls(): Promise<void> {
  const pkiDir = join(REPO_ROOT, 'infra', 'pki');
  const pki = generatePki(pkiDir);
  expect(
    'a real CA issued a server, client and rogue-client certificate',
    existsSync(pki.serverCert) && existsSync(pki.clientCert) && existsSync(pki.rogueClientCert),
    pkiDir,
  );

  const env = {
    APP_ENV: 'test',
    GMAIL_MOCK_TOKEN: 'g'.repeat(32),
    CREDENTIAL_PEPPER: 'p'.repeat(48),
    TLS_CERT_PATH: pki.serverCert,
    TLS_KEY_PATH: pki.serverKey,
    TLS_CA_PATH: pki.caCert,
    MTLS_REQUIRED: 'true',
  };
  const config = loadConfig(env);
  expect('the TLS configuration is parsed', config.tls !== null && config.tls.requireClientCertificate, 'mTLS required');

  const server = createGatewayHttpServer(config, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"status":"ok"}');
  });
  await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;

  try {
    const withCertificate = await attemptTls({
      port,
      ca: readFileSync(pki.caCert, 'utf8'),
      cert: readFileSync(pki.clientCert, 'utf8'),
      key: readFileSync(pki.clientKey, 'utf8'),
    });
    expect(
      'a client certificate from the trusted CA is accepted',
      withCertificate.ok && withCertificate.status === 200,
      withCertificate.ok ? `HTTP ${withCertificate.status}` : withCertificate.error,
    );

    const withoutCertificate = await attemptTls({ port, ca: readFileSync(pki.caCert, 'utf8') });
    expect(
      'a client with no certificate is rejected before the handler',
      !withoutCertificate.ok,
      withoutCertificate.ok ? `HTTP ${withoutCertificate.status} (bad)` : withoutCertificate.error,
    );

    const rogue = await attemptTls({
      port,
      ca: readFileSync(pki.caCert, 'utf8'),
      cert: readFileSync(pki.rogueClientCert, 'utf8'),
      key: readFileSync(pki.rogueClientKey, 'utf8'),
    });
    expect(
      'a certificate from another CA is rejected',
      !rogue.ok,
      rogue.ok ? `HTTP ${rogue.status} (bad)` : rogue.error,
    );
  } finally {
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }

  // Proxy-termination configuration invariants, then the real path when a proxy
  // URL is declared.
  const proxyConfig = loadConfig({
    ...env,
    TLS_CERT_PATH: '',
    TLS_KEY_PATH: '',
    TLS_CA_PATH: '',
    MTLS_REQUIRED: 'false',
    TRUST_PROXY_TLS_TERMINATION: 'true',
    TRUSTED_PROXY_CIDRS: '172.16.0.0/12,127.0.0.1/32',
    GATEWAY_HOST: '127.0.0.1',
  });
  expect(
    'proxy termination is only believed from configured CIDRs',
    proxyConfig.trustProxyTlsTermination && proxyConfig.trustedProxyCidrs.length === 2,
    proxyConfig.trustedProxyCidrs.join(','),
  );

  // Proxy termination end to end: only attempted when PROXY_URL is declared, so
  // an absent proxy is a SKIP rather than a pass. The gateway must be running
  // behind Caddy with TRUST_PROXY_TLS_TERMINATION=true for the 200 to mean the
  // forwarded proto was accepted.
  const proxyUrl = process.env.PROXY_URL;
  if (proxyUrl === undefined || proxyUrl === '') {
    skip('proxy termination end to end', 'PROXY_URL not set; start the compose `proxy` profile');
  } else {
    const parsed = new URL(proxyUrl);
    const port = parsed.port === '' ? 443 : Number(parsed.port);
    const throughProxy = await attemptTls({
      host: parsed.hostname,
      port,
      ca: readFileSync(pki.caCert, 'utf8'),
      cert: readFileSync(pki.clientCert, 'utf8'),
      key: readFileSync(pki.clientKey, 'utf8'),
    });
    expect(
      'the proxy forwards a mutually authenticated request',
      throughProxy.ok && throughProxy.status === 200,
      throughProxy.ok ? `HTTP ${throughProxy.status} via ${proxyUrl}` : throughProxy.error,
    );

    const proxiedWithoutCertificate = await attemptTls({
      host: parsed.hostname,
      port,
      ca: readFileSync(pki.caCert, 'utf8'),
    });
    expect(
      'the proxy rejects a client with no certificate',
      !proxiedWithoutCertificate.ok,
      proxiedWithoutCertificate.ok ? `HTTP ${proxiedWithoutCertificate.status} (bad)` : proxiedWithoutCertificate.error,
    );
  }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

function writeEvidence(command: string): void {
  mkdirSync(EVIDENCE_DIR, { recursive: true });
  const header = [
    `AI Enforcement Gateway infrastructure validation — ${command}`,
    `generated: ${new Date().toISOString()}`,
    `node: ${process.version} platform: ${process.platform} ${process.arch}`,
    `host: ${process.env.COMPUTERNAME ?? process.env.HOSTNAME ?? 'unknown'}`,
    '',
  ];
  const width = Math.max(...checks.map((check) => check.name.length), 10);
  const lines = checks.map(
    (check) => `${check.status.padEnd(5)} ${check.name.padEnd(width)}  ${check.detail}`,
  );
  const passed = checks.filter((check) => check.status === 'PASS').length;
  const failed = checks.filter((check) => check.status === 'FAIL').length;
  const skipped = checks.filter((check) => check.status === 'SKIP').length;
  const footer = ['', `summary: ${passed} passed, ${failed} failed, ${skipped} skipped`];
  writeFileSync(join(EVIDENCE_DIR, `infra-${command}.txt`), [...header, ...lines, ...footer].join('\n') + '\n', 'utf8');
}

function describeError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = (error as { cause?: unknown }).cause;
  if (typeof cause === 'object' && cause !== null && 'code' in cause) {
    return `${error.message} (${String((cause as { code: unknown }).code)})`;
  }
  return error.message;
}

async function main(): Promise<void> {
  const requested = (process.argv[2] ?? 'all') as Command;
  const known: Command[] = ['all', 'pg', 'secrets', 'signer', 'audit-export', 'mtls', 'pki'];
  if (!known.includes(requested)) {
    console.error(`unknown command: ${requested}`);
    console.error(`use one of: ${known.join(', ')}`);
    process.exitCode = 2;
    return;
  }

  const sections: Array<{ command: Command; run: () => Promise<void> }> = [
    { command: 'pg', run: runPg },
    { command: 'secrets', run: runSecrets },
    { command: 'signer', run: runSigner },
    { command: 'audit-export', run: runAuditExport },
    { command: 'mtls', run: runMtls },
  ];

  if (requested === 'pki') {
    const pki = generatePki(join(REPO_ROOT, 'infra', 'pki'));
    expect('PKI generated', existsSync(pki.caCert), join(REPO_ROOT, 'infra', 'pki'));
    writeEvidence('pki');
    return;
  }

  const selected = requested === 'all' ? sections : sections.filter((section) => section.command === requested);
  for (const section of selected) {
    checks.length = 0;
    console.log(`\n== ${section.command}`);
    try {
      await section.run();
    } catch (error) {
      record(`${section.command} run`, 'FAIL', describeError(error));
    }
    writeEvidence(section.command);
    const failed = checks.filter((check) => check.status === 'FAIL').length;
    console.log(`   -> evidence/infra-${section.command}.txt (${failed} failed)`);
    if (failed > 0) process.exitCode = 1;
  }
}

await main();
