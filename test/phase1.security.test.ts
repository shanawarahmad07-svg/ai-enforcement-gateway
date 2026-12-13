import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';
import { createDatabase } from '../src/db/database.ts';
import { createGatewayHandler } from '../src/gateway.ts';
import type { AuditStore } from '../src/audit/store.ts';
import type { AuditEvent, VerifyReport } from '../src/types.ts';
import { PermissionStore } from '../src/permissions/store.ts';
import { OperationStore } from '../src/idempotency/operations.ts';
import { EnforcementService } from '../src/enforcement/service.ts';
import { GmailClient } from '../src/downstream/gmailClient.ts';
import { IssuerKeyStore } from '../src/permissions/keyring.ts';
import { AgentStore } from '../src/identity/agentStore.ts';
import { AdminStore } from '../src/identity/adminStore.ts';
import { NonceStore } from '../src/identity/nonces.ts';
import { MemoryRateLimiter } from '../src/security/rateLimit.ts';
import { SqlAdminAuditStore } from '../src/audit/adminStore.ts';
import { ReconciliationService } from '../src/reconciliation/service.ts';

interface ToolResponse {
  decision: string;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  event_id: string | null;
}

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('authentication failures are rejected and audited with zero downstream calls', async () => {
  const missing = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'), { key: null });
  assert.equal(missing.status, 401);
  assert.equal(((await missing.json()) as ToolResponse).reason_code, 'UNAUTHENTICATED');

  const wrong = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'), {
    key: 'wrong-key',
  });
  assert.equal(wrong.status, 401);

  const malformed = await fetch(`${stack.gateway.url}/v1/tools/send_email`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: 'Basic abc',
      'idempotency-key': 'idem_auth_malformed',
    },
    body: JSON.stringify(sendRequest(stack.permissionIds.send, 'task_send')),
  });
  assert.equal(malformed.status, 401);

  assert.equal((await stack.stats()).authorizedSendRequests, 0);

  const audit = (await (await stack.admin('/v1/admin/audit/events?org_id=unknown')).json()) as {
    events: Array<{ agent_id: string; reason_code: string; decision: string }>;
  };
  assert.equal(audit.events.length, 3);
  assert.ok(audit.events.every((event) => event.agent_id === 'unauthenticated'));
  assert.ok(audit.events.every((event) => event.decision === 'BLOCK'));
});

test('transport-level rejections fail closed', async () => {
  const wrongType = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'), {
    contentType: 'text/plain',
  });
  assert.equal(wrongType.status, 415);
  assert.equal(((await wrongType.json()) as ToolResponse).reason_code, 'UNSUPPORTED_MEDIA_TYPE');

  const badJson = await stack.call('send_email', null, { rawBody: '{"task_id":' });
  assert.equal(badJson.status, 400);
  assert.equal(((await badJson.json()) as ToolResponse).reason_code, 'INVALID_JSON');

  const oversized = await stack.call('send_email', null, {
    rawBody: JSON.stringify({
      task_id: 'task_send',
      permission_id: stack.permissionIds.send,
      arguments: { to: 'a@example.com', subject: 'x', body: 'y'.repeat(70_000) },
    }),
  });
  assert.equal(oversized.status, 413);
  assert.equal(((await oversized.json()) as ToolResponse).reason_code, 'BODY_TOO_LARGE');

  assert.equal((await stack.stats()).authorizedSendRequests, 0);
});

test('bypass attempt: direct downstream calls without the gateway credential are rejected', async () => {
  const direct = await fetch(`${stack.gmail.url}/gmail/v1/users/me/messages/send`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ to: ['customer@example.com'], subject: 'Bypass', body: 'direct' }),
  });
  assert.equal(direct.status, 401);

  const wrongToken = await fetch(`${stack.gmail.url}/gmail/v1/users/me/messages/send`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: 'Bearer not-the-gateway-credential',
    },
    body: JSON.stringify({ to: ['customer@example.com'], subject: 'Bypass', body: 'direct' }),
  });
  assert.equal(wrongToken.status, 401);

  const stats = await stack.stats();
  assert.equal(stats.authorizedSendRequests, 0);
  assert.equal(stats.rejectedRequests, 2);
});

test('gateway downtime does not create a silent bypass in the protected path', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const allowed = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'));
  const allowedBody = await allowed.json();
  assert.equal(
    allowed.status,
    200,
    JSON.stringify({ response: allowedBody, gateway_logs: stack.gateway.logs() }),
  );
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);

  await stack.stopGateway();
  await assert.rejects(fetch(`${stack.gateway.url}/v1/tools/send_email`, { method: 'POST' }));

  // The agent has no downstream credential of its own in this architecture.
  const direct = await fetch(`${stack.gmail.url}/gmail/v1/users/me/messages/send`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ to: ['customer@example.com'], subject: 'While gateway is down', body: 'direct' }),
  });
  assert.equal(direct.status, 401);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);
});

test('FAIL CLOSED: if audit storage is unavailable, an ALLOW decision cannot execute', async (t) => {
  await stack.stopGateway();
  const db = await createDatabase({ databaseUrl: null, pgliteDataDir: stack.dataDir });
  t.after(async () => {
    await db.close();
    await stack.stop();
  });

  const brokenStore: AuditStore = {
    append: async (): Promise<AuditEvent> => {
      throw new Error('simulated audit database outage');
    },
    verify: async (): Promise<VerifyReport> => {
      throw new Error('unavailable');
    },
    list: async () => {
      throw new Error('unavailable');
    },
  };

  const issuerKeys = new IssuerKeyStore(db);
  const agents = new AgentStore(db, stack.config.credentialPepper);
  const admins = new AdminStore(db, stack.config.credentialPepper);
  const nonces = new NonceStore(db);
  const permissions = new PermissionStore(db);
  const operations = new OperationStore(db);
  const gmail = new GmailClient(stack.config.gmailMockUrl, stack.gmailToken, 5_000);
  const service = new EnforcementService({
    config: stack.config,
    audit: brokenStore,
    permissions,
    operations,
    gmail,
    issuerKeys,
    log: () => undefined,
  });
  const adminAudit = new SqlAdminAuditStore(db);
  const reconciliation = new ReconciliationService({ audit: brokenStore, operations, gmail });
  const handler = createGatewayHandler({
    config: stack.config,
    agents,
    admins,
    audit: brokenStore,
    adminAudit,
    db,
    service,
    permissions,
    operations,
    integrations: [],
    issuerKeys,
    nonces,
    rateLimiter: new MemoryRateLimiter(),
    reconciliation,
    log: () => undefined,
  });

  const server = createServer((req, res) => {
    handler(req, res).catch(() => {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.end();
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  t.after(
    () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  );

  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseline = (await stack.stats()).authorizedSendRequests;
  const response = await fetch(`http://127.0.0.1:${address.port}/v1/tools/send_email`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${stack.key}`,
      'idempotency-key': 'idem_audit_outage',
    },
    body: JSON.stringify(sendRequest(stack.permissionIds.send, 'task_send')),
  });

  assert.equal(response.status, 503);
  const body = (await response.json()) as ToolResponse;
  assert.equal(body.decision, 'BLOCK');
  assert.equal(body.reason_code, 'AUDIT_UNAVAILABLE');
  assert.equal(body.executed, false);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
});
