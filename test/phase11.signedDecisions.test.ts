import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import {
  createDecisionSigner,
  decisionKeyInfo,
  verifySignedDecision,
} from '../src/security/decisionSigning.ts';
import { EnforcementClient } from '../src/sdk/client.ts';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const PRIVATE_PEM = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const PUBLIC_PEM = publicKey.export({ type: 'spki', format: 'pem' }).toString();

test('a signed decision verifies and any field change is rejected', () => {
  const signer = createDecisionSigner(PRIVATE_PEM);
  const body = signer.sign({ decision: 'ALLOW', authorized: true, executed: true, execution_status: 'EXECUTED' });
  assert.equal(typeof body.decision_signature, 'string');
  assert.equal(body.decision_key_id, signer.keyId);
  assert.equal(decisionKeyInfo(signer).algorithm, 'Ed25519');
  assert.equal(verifySignedDecision(body, PUBLIC_PEM, signer.keyId).ok, true);

  const tampered = { ...body, executed: false };
  assert.equal(verifySignedDecision(tampered, PUBLIC_PEM, signer.keyId).ok, false);

  const unsigned = { ...body };
  delete (unsigned as Record<string, unknown>).decision_signature;
  assert.equal(verifySignedDecision(unsigned, PUBLIC_PEM).ok, false);

  const { publicKey: otherKey } = generateKeyPairSync('ed25519');
  const otherPem = otherKey.export({ type: 'spki', format: 'pem' }).toString();
  assert.equal(verifySignedDecision(body, otherPem, signer.keyId).ok, false);
  assert.equal(verifySignedDecision(body, PUBLIC_PEM, 'not-the-key-id').ok, false);
});

test('the signer rejects a non-Ed25519 key', () => {
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
  assert.throws(
    () => createDecisionSigner(rsa.export({ type: 'pkcs8', format: 'pem' }).toString()),
    /Ed25519/,
  );
});

let stack: TestStack;
const signer = createDecisionSigner(PRIVATE_PEM);

before(async () => {
  stack = await startStack({ env: { DECISION_SIGNING_KEY_PEM: PRIVATE_PEM } });
});

test('the gateway signs every decision and publishes the verification key', async () => {
  const keyResponse = await fetch(`${stack.gateway.url}/v1/gateway/decision-key`);
  assert.equal(keyResponse.status, 200);
  const keyBody = (await keyResponse.json()) as {
    key_id: string;
    algorithm: string;
    public_key_pem: string;
  };
  assert.equal(keyBody.key_id, signer.keyId);
  assert.equal(keyBody.algorithm, 'Ed25519');
  assert.equal(keyBody.public_key_pem.trim(), PUBLIC_PEM.trim());

  const blocked = await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  assert.equal(blocked.status, 403);
  const blockedBody = (await blocked.json()) as Record<string, unknown>;
  assert.equal(blockedBody.decision, 'BLOCK');
  assert.equal(verifySignedDecision(blockedBody, PUBLIC_PEM, signer.keyId).ok, true);

  const allowed = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'));
  assert.equal(allowed.status, 200);
  const allowedBody = (await allowed.json()) as Record<string, unknown>;
  assert.equal(allowedBody.decision, 'ALLOW');
  assert.equal(allowedBody.executed, true);
  assert.equal(verifySignedDecision(allowedBody, PUBLIC_PEM, signer.keyId).ok, true);
});

test('an SDK configured with the key accepts a genuine ALLOW', async () => {
  const client = new EnforcementClient({
    baseUrl: stack.gateway.url,
    token: stack.key,
    decisionPublicKey: PUBLIC_PEM,
    decisionKeyId: signer.keyId,
  });
  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: {
      to: ['customer@example.com'],
      subject: 'Signed decision',
      body: 'Verified by the reference SDK.',
    },
  });
  assert.equal(decision.decision, 'ALLOW');
  assert.equal(decision.executed, true);
  assert.notEqual(decision.body.decision_signature, undefined);
});

test('an SDK with the wrong key fails closed even for a genuine ALLOW', async () => {
  const { publicKey: wrongKey } = generateKeyPairSync('ed25519');
  const client = new EnforcementClient({
    baseUrl: stack.gateway.url,
    token: stack.key,
    decisionPublicKey: wrongKey.export({ type: 'spki', format: 'pem' }).toString(),
  });
  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: {
      to: ['customer@example.com'],
      subject: 'Wrong verification key',
      body: 'This must be refused.',
    },
  });
  assert.equal(decision.decision, 'BLOCK');
  assert.equal(decision.executed, false);
  assert.equal(decision.reason_code, 'DECISION_SIGNATURE_INVALID');
});

test('an SDK configured with a key blocks a response with no signature', async () => {
  const unsignedFetch: typeof fetch = async (input, init) => {
    const response = await fetch(input, init);
    const text = await response.text();
    const parsed = JSON.parse(text) as Record<string, unknown>;
    delete parsed.decision_signature;
    delete parsed.decision_key_id;
    delete parsed.decision_signed_at;
    return new Response(JSON.stringify(parsed), {
      status: response.status,
      headers: { 'content-type': 'application/json' },
    });
  };
  const client = new EnforcementClient({
    baseUrl: stack.gateway.url,
    token: stack.key,
    decisionPublicKey: PUBLIC_PEM,
    fetch: unsignedFetch,
  });
  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: {
      to: ['customer@example.com'],
      subject: 'Stripped signature',
      body: 'This must be refused.',
    },
  });
  assert.equal(decision.decision, 'BLOCK');
  assert.equal(decision.reason_code, 'DECISION_SIGNATURE_INVALID');
});

after(async () => {
  if (stack) await stack.stop();
});
