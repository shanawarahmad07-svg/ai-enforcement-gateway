import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

import { startStack, type TestStack } from './fixtures.ts';

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

interface ConsoleResponse {
  status: number;
  body: string;
  headers: Headers;
}

async function consolePage(method = 'GET'): Promise<ConsoleResponse> {
  const response = await fetch(`${stack.gateway.url}/console`, { method });
  return { status: response.status, body: await response.text(), headers: response.headers };
}

test('the operator console is served with a strict nonce-based policy', async () => {
  const page = await consolePage();
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-type') ?? '', /text\/html/);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(page.headers.get('x-frame-options'), 'DENY');

  const csp = page.headers.get('content-security-policy') ?? '';
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /connect-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  const nonceMatch = csp.match(/script-src 'nonce-([^']+)'/);
  assert.ok(nonceMatch, 'the policy contains a script nonce');
  const nonce = nonceMatch[1] as string;
  assert.ok(page.body.includes(`<script nonce="${nonce}">`), 'the inline script carries the nonce');
  assert.ok(page.body.includes(`<style nonce="${nonce}">`), 'the inline style carries the nonce');
  assert.ok(!csp.includes("script-src 'unsafe-inline'"), 'inline script is not allowed without the nonce');
});

test('the console contains no credentials or hidden privileged fallback', async () => {
  const page = await consolePage();
  assert.equal(page.body.includes(stack.adminKey), false, 'the admin token is not embedded');
  assert.equal(page.body.includes(stack.key), false, 'the agent token is not embedded');
  assert.equal(page.body.includes(stack.credentialPepper), false, 'the pepper is not embedded');
  // The page calls the existing authenticated admin API rather than carrying a decision path of its own.
  assert.ok(page.body.includes('/v1/admin/approvals'));
  assert.ok(page.body.includes('/v1/admin/supervised-tasks'));
  assert.ok(page.body.includes("authorization: 'Bearer ' + token"));
});

test('the console rejects non-GET methods', async () => {
  const response = await fetch(`${stack.gateway.url}/console`, { method: 'POST' });
  assert.equal(response.status, 405);
  assert.equal(response.headers.get('allow'), 'GET');
  assert.deepEqual(await response.json(), { error: 'METHOD_NOT_ALLOWED' });
});

test('the decision-key route is fail-closed when no signer is configured', async () => {
  const response = await fetch(`${stack.gateway.url}/v1/gateway/decision-key`);
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { error: 'DECISION_SIGNING_NOT_CONFIGURED' });

  const post = await fetch(`${stack.gateway.url}/v1/gateway/decision-key`, { method: 'POST' });
  assert.equal(post.status, 405);
  assert.equal(post.headers.get('allow'), 'GET');
});

test('healthz reports phase 10 and MCP reports version 0.10.0', async () => {
  const health = await fetch(`${stack.gateway.url}/healthz`);
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), {
    status: 'ok',
    service: 'ai-enforcement-gateway',
    phase: 10,
  });

  const init = await stack.mcp('initialize');
  assert.equal(init.status, 200);
  const body = (await init.json()) as { result?: { serverInfo?: { version?: string } } };
  assert.equal(body.result?.serverInfo?.version, '0.10.0');
});
