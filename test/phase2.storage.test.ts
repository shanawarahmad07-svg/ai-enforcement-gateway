import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { AuditEvent, AuditEventInput, Agent } from '../src/types.ts';
import type { AuditStore } from '../src/audit/store.ts';
import type { GatewayConfig } from '../src/config.ts';
import type { PermissionRecord } from '../src/permissions/types.ts';
import type { PermissionStore } from '../src/permissions/store.ts';
import type { OperationStore } from '../src/idempotency/operations.ts';
import type { GmailClient, GmailSendResult } from '../src/downstream/gmailClient.ts';
import { EnforcementService } from '../src/enforcement/service.ts';
import {
  buildPermissionPayload,
  generateIssuerKeyPair,
  issuePermission,
  publicKeysEnv,
} from '../src/permissions/issuer.ts';
import { loadPublicKeys } from '../src/permissions/keys.ts';

const config = {
  host: '127.0.0.1',
  port: 0,
  appEnv: 'test',
  production: false,
  gmailMockUrl: 'http://127.0.0.1:1',
  gmailCredential: 'x'.repeat(32),
  credentialPepper: 'p'.repeat(32),
  credentialPepperPrevious: null,
  agentRegistryPath: '',
  integrationsPath: '',
  databaseUrl: null,
  pgliteDataDir: 'memory://',
  adminBootstrapToken: null,
  adminBootstrapScopes: ['*'],
  adminBootstrapOrgId: null,
  adminBootstrapExpiresInSeconds: 24 * 60 * 60,
  adminRateLimitPerMinute: 120,
  adminAuthFailureLimitPerMinute: 10,
  rateLimitBackend: 'memory',
  agentAuthFailureLimitPerMinute: 60,
  requireSignedAgentAuth: false,
  requireCredentialExpiry: true,
  defaultCredentialTtlSeconds: 90 * 24 * 60 * 60,
  maxBodyBytes: 65_536,
  downstreamTimeoutMs: 5_000,
  tls: null,
  trustProxyTlsTermination: false,
  trustedProxyCidrs: [],
  nonceRetentionHours: 24,
  operationRetentionDays: 90,
  rateLimitRetentionMinutes: 60,
  approvalRetentionDays: 30,
  retentionIntervalSeconds: 0,
  reconcileMinAgeSeconds: 60,
  auditExportUrl: null,
  auditExportSecret: null,
  decisionSigningKeyPem: null,
  decisionSigningKeyPath: null,
} satisfies GatewayConfig;

const agent: Agent = {
  agent_id: 'agent_test',
  org_id: 'org_test',
  active: true,
  credential_id: randomUUID(),
  scopes: ['tools:send_email'],
  allowed_ips: [],
  auth_method: 'bearer',
};

function issuerKeysFor(publicKeys: Map<string, import('node:crypto').KeyObject>): import('../src/permissions/keyring.ts').IssuerKeyStore {
  return {
    resolve: async (keyId: string) => {
      const key = publicKeys.get(keyId);
      return key
        ? { ok: true as const, key, record: {} as never }
        : { ok: false as const, code: 'PERMISSION_KEY_UNKNOWN', message: 'unknown key' };
    },
  } as unknown as import('../src/permissions/keyring.ts').IssuerKeyStore;
}

function fakeAudit(): { store: AuditStore; events: AuditEvent[] } {
  const events: AuditEvent[] = [];
  const store: AuditStore = {
    append: async (input: AuditEventInput): Promise<AuditEvent> => {
      const event: AuditEvent = {
        ...input,
        seq: events.length + 1,
        event_id: randomUUID(),
        prev_hash: '0'.repeat(64),
        event_hash: 'a'.repeat(64),
        created_at: input.ts,
      };
      events.push(event);
      return event;
    },
    verify: async () => ({
      ok: true,
      org_id: 'org_test',
      checked: events.length,
      head_hash: 'a'.repeat(64),
      first_bad_seq: null,
      reason: null,
    }),
    list: async () => events,
  };
  return { store, events };
}

function context(permissionId: string, inputHash: string) {
  return {
    agent,
    task_id: 'task_send',
    permission_id: permissionId,
    idempotency_key: 'idem_storage_outage',
    args: { to: ['customer@example.com'], subject: 'Hello', body: 'Body' },
    input_hash: inputHash,
    transport: 'http' as const,
    started_at: performance.now(),
  };
}

test('a permission-store outage fails closed and is audited, with zero downstream calls', async () => {
  const audit = fakeAudit();
  let gmailCalls = 0;
  const permissions = {
    get: async (): Promise<PermissionRecord | null> => {
      throw new Error('simulated permission store outage');
    },
  } as unknown as PermissionStore;
  const operations = {} as OperationStore;
  const gmail = {
    send: async (): Promise<GmailSendResult> => {
      gmailCalls++;
      return { status: 'EXECUTED', downstream_latency_ms: 1 };
    },
  } as unknown as GmailClient;

  const service = new EnforcementService({
    config,
    audit: audit.store,
    permissions,
    operations,
    gmail,
    issuerKeys: issuerKeysFor(new Map()),
    log: () => undefined,
  });

  const outcome = await service.enforceSendEmail(context(randomUUID(), 'b'.repeat(64)));
  assert.equal(outcome.status_code, 503);
  assert.equal(outcome.body.reason_code, 'PERMISSION_STORE_UNAVAILABLE');
  assert.equal(outcome.body.executed, false);
  assert.equal(gmailCalls, 0, 'no downstream call may occur when storage fails');
  assert.equal(audit.events.length, 1);
  assert.equal(audit.events[0]?.decision, 'BLOCK');
  assert.equal(audit.events[0]?.reason_code, 'PERMISSION_STORE_UNAVAILABLE');
});

test('an operation-ledger outage fails closed and is audited, with zero downstream calls', async () => {
  const audit = fakeAudit();
  const issuer = generateIssuerKeyPair('storage-test-issuer');
  const signed = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_send',
      permission: 'send_allowed',
      key_id: issuer.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
      max_uses: 10,
    }),
    issuer.private_key_pem,
  );
  const record: PermissionRecord = {
    permission_id: signed.payload.permission_id,
    org_id: signed.payload.org_id,
    agent_id: signed.payload.agent_id,
    task_id: signed.payload.task_id,
    payload: signed.payload,
    signature: signed.signature,
    key_id: signed.payload.key_id,
    permission: signed.payload.permission,
    actions: signed.payload.actions,
    issuer: signed.payload.issuer,
    issued_at: signed.payload.issued_at,
    expires_at: signed.payload.expires_at,
    max_uses: signed.payload.max_uses,
    uses: 0,
    revoked_at: null,
    created_at: new Date().toISOString(),
  };

  let gmailCalls = 0;
  const permissions = {
    get: async (): Promise<PermissionRecord> => record,
    consume: async () => {
      throw new Error('should not consume before the idempotency claim');
    },
  } as unknown as PermissionStore;
  const operations = {
    claim: async () => {
      throw new Error('simulated operation ledger outage');
    },
  } as unknown as OperationStore;
  const gmail = {
    send: async (): Promise<GmailSendResult> => {
      gmailCalls++;
      return { status: 'EXECUTED', downstream_latency_ms: 1 };
    },
  } as unknown as GmailClient;

  const service = new EnforcementService({
    config,
    audit: audit.store,
    permissions,
    operations,
    gmail,
    issuerKeys: issuerKeysFor(
      loadPublicKeys({ PERMISSION_PUBLIC_KEYS: publicKeysEnv([issuer]) } as NodeJS.ProcessEnv),
    ),
    log: () => undefined,
  });

  const outcome = await service.enforceSendEmail(
    context(signed.payload.permission_id, 'c'.repeat(64)),
  );
  assert.equal(outcome.status_code, 503);
  assert.equal(outcome.body.reason_code, 'IDEMPOTENCY_STORE_UNAVAILABLE');
  assert.equal(outcome.body.executed, false);
  assert.equal(gmailCalls, 0, 'no downstream call may occur when the operation ledger fails');
  assert.equal(audit.events.length, 1);
  assert.equal(audit.events[0]?.decision, 'BLOCK');
  assert.equal(audit.events[0]?.reason_code, 'IDEMPOTENCY_STORE_UNAVAILABLE');
});
