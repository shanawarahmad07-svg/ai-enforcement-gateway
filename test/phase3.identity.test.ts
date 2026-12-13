import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createPrivateKey, randomUUID, sign } from 'node:crypto';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';
import { delay } from '../src/dev/harness.ts';
import { createDatabase } from '../src/db/database.ts';
import { IssuerKeyStore } from '../src/permissions/keyring.ts';
import { generateIssuerKeyPair, issuePermission, buildPermissionPayload } from '../src/permissions/issuer.ts';
import { sha256Hex } from '../src/util/hash.ts';

interface ToolResponse {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  event_id: string | null;
}

interface IssuedCredential {
  credential_id: string;
  token: string;
  signing_public_key: string | null;
  signing_private_key?: string;
}

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

async function createAgent(agentId: string, orgId = 'org_test'): Promise<void> {
  const response = await stack.adminJson('/v1/admin/agents', 'POST', { agent_id: agentId, org_id: orgId });
  const text = await response.text();
  assert.equal(response.status, 201, text);
}

async function issueCredential(
  agentId: string,
  body: Record<string, unknown> = {},
): Promise<IssuedCredential> {
  const response = await stack.adminJson(`/v1/admin/agents/${agentId}/credentials`, 'POST', {
    scopes: ['tools:send_email'],
    ...body,
  });
  const text = await response.text();
  assert.equal(response.status, 201, text);
  return JSON.parse(text) as IssuedCredential;
}

function signedHeaders(input: {
  credentialId: string;
  privateKeyPem: string;
  body: string;
  path: string;
  timestamp?: string;
  nonce?: string;
  tamperSignature?: boolean;
}): Record<string, string> {
  const timestamp = input.timestamp ?? String(Math.floor(Date.now() / 1000));
  const nonce = input.nonce ?? randomUUID();
  const canonical = [
    'AEG-REQUEST-V1',
    'POST',
    input.path,
    timestamp,
    nonce,
    sha256Hex(input.body),
  ].join('\n');
  const privateKey = createPrivateKey(input.privateKeyPem);
  let signature = sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64url');
  if (input.tamperSignature) signature = `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;
  return {
    authorization: `AEG-Signature ${input.credentialId}`,
    'content-type': 'application/json',
    'x-aeg-timestamp': timestamp,
    'x-aeg-nonce': nonce,
    'x-aeg-signature': signature,
    'x-aeg-algorithm': 'ed25519',
  };
}

async function registerIssuerKey(key: { key_id: string; public_key_base64: string }, extra: Record<string, unknown> = {}) {
  return stack.adminJson('/v1/admin/issuer-keys', 'POST', {
    key_id: key.key_id,
    public_key: key.public_key_base64,
    ...extra,
  });
}

test('cross-agent credentials cannot use another agent permission, and revocation is immediate', async () => {
  await createAgent('agent_cross_a');
  await createAgent('agent_cross_b');
  const credentialA = await issueCredential('agent_cross_a');
  const credentialB = await issueCredential('agent_cross_b');

  const signed = stack.issue({ agent_id: 'agent_cross_a', task_id: 'task_cross_a' });
  assert.equal((await stack.register(signed)).status, 201);

  const allowed = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_cross_a'),
    { key: credentialA.token, idempotencyKey: `idem_cross_a_${randomUUID()}` },
  );
  assert.equal(allowed.status, 200);

  // Agent B is a valid, active identity, but the permission is bound to A.
  const crossAgent = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_cross_a'),
    { key: credentialB.token, idempotencyKey: `idem_cross_b_${randomUUID()}` },
  );
  assert.equal(crossAgent.status, 403);
  assert.equal(((await crossAgent.json()) as ToolResponse).reason_code, 'PERMISSION_AGENT_MISMATCH');

  const revoke = await stack.adminJson(
    `/v1/admin/agents/agent_cross_a/credentials/${credentialA.credential_id}/revoke`,
    'POST',
  );
  assert.equal(revoke.status, 200);

  const afterRevoke = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_cross_a'),
    { key: credentialA.token, idempotencyKey: `idem_cross_revoked_${randomUUID()}` },
  );
  assert.equal(afterRevoke.status, 401);
  assert.equal(((await afterRevoke.json()) as ToolResponse).reason_code, 'AGENT_CREDENTIAL_REVOKED');
});

test('expired agent credentials are rejected', async () => {
  await createAgent('agent_expiring');
  const credential = await issueCredential('agent_expiring', { expires_in_seconds: 1 });
  const signed = stack.issue({ agent_id: 'agent_expiring', task_id: 'task_expiring' });
  assert.equal((await stack.register(signed)).status, 201);

  await delay(1_500);
  const response = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_expiring'),
    { key: credential.token, idempotencyKey: `idem_expired_${randomUUID()}` },
  );
  assert.equal(response.status, 401);
  assert.equal(((await response.json()) as ToolResponse).reason_code, 'AGENT_CREDENTIAL_EXPIRED');
});

test('signed requests reject invalid signatures and stale timestamps', async () => {
  await createAgent('agent_signed');
  const credential = await issueCredential('agent_signed', { generate_signing_key: true });
  assert.ok(credential.signing_private_key);
  const signed = stack.issue({ agent_id: 'agent_signed', task_id: 'task_signed' });
  assert.equal((await stack.register(signed)).status, 201);

  const path = '/v1/tools/send_email';
  const body = JSON.stringify(sendRequest(signed.payload.permission_id, 'task_signed'));

  const invalid = await fetch(`${stack.gateway.url}${path}`, {
    method: 'POST',
    headers: {
      ...signedHeaders({
        credentialId: credential.credential_id,
        privateKeyPem: credential.signing_private_key,
        body,
        path,
        tamperSignature: true,
      }),
      'idempotency-key': `idem_bad_sig_${randomUUID()}`,
    },
    body,
  });
  assert.equal(invalid.status, 401);
  assert.equal(((await invalid.json()) as ToolResponse).reason_code, 'REQUEST_SIGNATURE_INVALID');

  const stale = await fetch(`${stack.gateway.url}${path}`, {
    method: 'POST',
    headers: {
      ...signedHeaders({
        credentialId: credential.credential_id,
        privateKeyPem: credential.signing_private_key,
        body,
        path,
        timestamp: String(Math.floor(Date.now() / 1000) - 3_600),
      }),
      'idempotency-key': `idem_stale_${randomUUID()}`,
    },
    body,
  });
  assert.equal(stale.status, 401);
  assert.equal(((await stale.json()) as ToolResponse).reason_code, 'REQUEST_TIMESTAMP_INVALID');
});

test('signed requests are single-use and replay is rejected by nonce', async () => {
  await createAgent('agent_replay');
  const credential = await issueCredential('agent_replay', { generate_signing_key: true });
  assert.ok(credential.signing_private_key);
  const signed = stack.issue({ agent_id: 'agent_replay', task_id: 'task_replay' });
  assert.equal((await stack.register(signed)).status, 201);

  const path = '/v1/tools/send_email';
  const body = JSON.stringify(sendRequest(signed.payload.permission_id, 'task_replay'));
  const headers = signedHeaders({
    credentialId: credential.credential_id,
    privateKeyPem: credential.signing_private_key,
    body,
    path,
  });

  const first = await fetch(`${stack.gateway.url}${path}`, {
    method: 'POST',
    headers: { ...headers, 'idempotency-key': `idem_replay_first_${randomUUID()}` },
    body,
  });
  assert.equal(first.status, 200);

  const replay = await fetch(`${stack.gateway.url}${path}`, {
    method: 'POST',
    headers: { ...headers, 'idempotency-key': `idem_replay_second_${randomUUID()}` },
    body,
  });
  assert.equal(replay.status, 401);
  assert.equal(((await replay.json()) as ToolResponse).reason_code, 'REPLAY_DETECTED');
});

test('administrator credentials are scoped and unauthenticated access is rejected', async () => {
  const anonymous = await fetch(`${stack.gateway.url}/v1/admin/audit/events?org_id=org_test`);
  assert.equal(anonymous.status, 401);

  const agentToken = await fetch(`${stack.gateway.url}/v1/admin/audit/events?org_id=org_test`, {
    headers: { authorization: `Bearer ${stack.key}` },
  });
  assert.equal(agentToken.status, 401);

  const issued = await stack.adminJson('/v1/admin/admin-credentials', 'POST', {
    admin_id: 'auditor',
    scopes: ['audit:read'],
  });
  const issuedText = await issued.text();
  assert.equal(issued.status, 201, issuedText);
  const scopedToken = (JSON.parse(issuedText) as { token: string }).token;

  const allowed = await fetch(`${stack.gateway.url}/v1/admin/audit/events?org_id=org_test`, {
    headers: { authorization: `Bearer ${scopedToken}` },
  });
  assert.equal(allowed.status, 200);

  const denied = await fetch(`${stack.gateway.url}/v1/admin/issuer-keys`, {
    headers: { authorization: `Bearer ${scopedToken}` },
  });
  assert.equal(denied.status, 403);
  assert.equal(((await denied.json()) as { required_scope: string }).required_scope, 'issuer_keys:read');

  assert.ok(stack.gateway.logs().includes('admin_auth_failed'), 'admin authentication failures must be logged');
});

test('repeated administrator authentication failures are rate limited', async () => {
  const token = `adm_${randomUUID()}_${'x'.repeat(43)}`;
  let sawRateLimit = false;
  for (let attempt = 0; attempt < 12; attempt += 1) {
    const response = await fetch(`${stack.gateway.url}/v1/admin/audit/events?org_id=org_test`, {
      headers: { authorization: `Bearer ${token}` },
    });
    if (response.status === 429) {
      sawRateLimit = true;
      break;
    }
    assert.equal(response.status, 401);
  }
  assert.equal(sawRateLimit, true, 'repeated admin auth failures must eventually be rate limited');
});

test('credential material is never returned by listings, audit events, or logs', async () => {
  await createAgent('agent_leak');
  const credential = await issueCredential('agent_leak');

  const listing = await stack.admin('/v1/admin/agents/agent_leak/credentials');
  const listingText = await listing.text();
  assert.equal(listing.status, 200);
  assert.equal(listingText.includes(credential.token), false);
  assert.equal(listingText.includes('key_hash'), false);

  const events = await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=500');
  const eventsText = await events.text();
  assert.equal(eventsText.includes(credential.token), false);
  assert.equal(eventsText.includes(stack.credentialPepper), false);

  const logs = stack.gateway.logs();
  assert.equal(logs.includes(stack.key), false);
  assert.equal(logs.includes(credential.token), false);
  assert.equal(logs.includes(stack.credentialPepper), false);
  assert.equal(logs.includes(stack.gmailToken), false);
});

test('issuer key rotation retains permissions signed by a retired key', async () => {
  const keyA = generateIssuerKeyPair('rotation-key-a');
  const keyB = generateIssuerKeyPair('rotation-key-b');
  const keyANotAfter = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toISOString();
  assert.equal((await registerIssuerKey(keyA, { not_after: keyANotAfter })).status, 201);
  assert.equal((await registerIssuerKey(keyB)).status, 201);

  const oldPermission = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_rotation_old',
      permission: 'send_allowed',
      key_id: keyA.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
      max_uses: 10,
    }),
    keyA.private_key_pem,
  );
  assert.equal((await stack.register(oldPermission)).status, 201);

  const retire = await stack.adminJson(`/v1/admin/issuer-keys/${keyA.key_id}/retire`, 'POST', {});
  assert.equal(retire.status, 200);
  const retiredKey = ((await retire.json()) as { key: { status: string; not_after: string } }).key;
  assert.equal(retiredKey.status, 'retired');
  // Retirement must not shorten an existing validity window.
  assert.equal(retiredKey.not_after, keyANotAfter);

  const oldStillWorks = await stack.call(
    'send_email',
    sendRequest(oldPermission.payload.permission_id, 'task_rotation_old'),
    { idempotencyKey: `idem_rotation_old_${randomUUID()}` },
  );
  assert.equal(oldStillWorks.status, 200);

  const newPermission = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_rotation_new',
      permission: 'send_allowed',
      key_id: keyB.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
      max_uses: 10,
    }),
    keyB.private_key_pem,
  );
  assert.equal((await stack.register(newPermission)).status, 201);
  const newWorks = await stack.call(
    'send_email',
    sendRequest(newPermission.payload.permission_id, 'task_rotation_new'),
    { idempotencyKey: `idem_rotation_new_${randomUUID()}` },
  );
  assert.equal(newWorks.status, 200);
});

test('revoked issuer keys reject permissions that were signed before revocation', async () => {
  const key = generateIssuerKeyPair('revoked-issuer-key');
  assert.equal((await registerIssuerKey(key)).status, 201);
  const signed = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_revoked_issuer',
      permission: 'send_allowed',
      key_id: key.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
      max_uses: 10,
    }),
    key.private_key_pem,
  );
  assert.equal((await stack.register(signed)).status, 201);

  const revoke = await stack.adminJson(`/v1/admin/issuer-keys/${key.key_id}/revoke`, 'POST');
  assert.equal(revoke.status, 200);

  const response = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_revoked_issuer'),
    { idempotencyKey: `idem_revoked_issuer_${randomUUID()}` },
  );
  assert.equal(response.status, 403);
  assert.equal(((await response.json()) as ToolResponse).reason_code, 'ISSUER_KEY_REVOKED');
});

test('expired issuer keys reject permissions at use time', async () => {
  const key = generateIssuerKeyPair('expiring-issuer-key');
  const notAfter = new Date(Date.now() + 3_000).toISOString();
  assert.equal((await registerIssuerKey(key, { not_after: notAfter })).status, 201);

  const signed = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_expiring_issuer',
      permission: 'send_allowed',
      key_id: key.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
      max_uses: 10,
    }),
    key.private_key_pem,
  );
  assert.equal((await stack.register(signed)).status, 201);

  await delay(3_500);
  const response = await stack.call(
    'send_email',
    sendRequest(signed.payload.permission_id, 'task_expiring_issuer'),
    { idempotencyKey: `idem_expiring_issuer_${randomUUID()}` },
  );
  assert.equal(response.status, 403);
  assert.equal(((await response.json()) as ToolResponse).reason_code, 'ISSUER_KEY_EXPIRED');
});

test('concurrent key registration and rotation remains consistent', async (t) => {
  const db = await createDatabase({ databaseUrl: null, pgliteDataDir: 'memory://' });
  t.after(async () => {
    await db.close();
  });
  const store = new IssuerKeyStore(db);

  const primary = generateIssuerKeyPair('concurrent-primary');
  await store.register({ key_id: primary.key_id, public_key: primary.public_key_base64 });

  const secondary = generateIssuerKeyPair('concurrent-secondary');
  const now = new Date();
  const results = await Promise.all([
    store.retire(primary.key_id),
    store.register({ key_id: secondary.key_id, public_key: secondary.public_key_base64 }),
    ...Array.from({ length: 8 }, () => store.resolve(primary.key_id, now)),
  ]);

  const resolutions = results.slice(2) as Array<{ ok: boolean }>;
  assert.ok(resolutions.every((result) => result.ok), 'retirement must not invalidate in-flight verification');

  const retired = await store.get(primary.key_id);
  assert.equal(retired?.status, 'retired');
  assert.ok(retired?.not_after, 'retirement must set a verification grace deadline');

  const extra = Array.from({ length: 8 }, (_, index) => generateIssuerKeyPair(`concurrent-extra-${index}`));
  const created = await Promise.all(
    extra.map((key) => store.register({ key_id: key.key_id, public_key: key.public_key_base64 })),
  );
  assert.ok(created.every((result) => result.created));

  const listed = await store.list();
  assert.equal(listed.filter((record) => record.status === 'active').length, 9);

  const revived = await store.resolve(primary.key_id, now);
  assert.equal(revived.ok, true);
  assert.equal((await store.revoke(primary.key_id)), true);
  const revoked = await store.resolve(primary.key_id, now);
  assert.equal(revoked.ok, false);
  if (!revoked.ok) assert.equal(revoked.code, 'ISSUER_KEY_REVOKED');
});

test('issuer key expiry and revocation are enforced by the store clock', async (t) => {
  const db = await createDatabase({ databaseUrl: null, pgliteDataDir: 'memory://' });
  t.after(async () => {
    await db.close();
  });
  const store = new IssuerKeyStore(db);
  const key = generateIssuerKeyPair('store-clock-key');
  await store.register({
    key_id: key.key_id,
    public_key: key.public_key_base64,
    not_before: new Date(Date.now() - 60_000).toISOString(),
    not_after: new Date(Date.now() - 1_000).toISOString(),
  });

  const expired = await store.resolve(key.key_id, new Date());
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.code, 'ISSUER_KEY_EXPIRED');

  const notYet = await store.register({
    key_id: 'future-key',
    public_key: generateIssuerKeyPair('future-key-material').public_key_base64,
    not_before: new Date(Date.now() + 60_000).toISOString(),
  });
  assert.equal(notYet.created, true);
  const future = await store.resolve('future-key', new Date());
  assert.equal(future.ok, false);
  if (!future.ok) assert.equal(future.code, 'ISSUER_KEY_NOT_YET_VALID');
});
