import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

import { startStack, sendRequest, type TestStack } from './fixtures.ts';

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('healthz reports the current phase', async () => {
  const response = await fetch(`${stack.gateway.url}/healthz`);
  assert.equal(response.status, 200);
  const body = (await response.json()) as { status: string; phase: number };
  assert.equal(body.status, 'ok');
  assert.equal(body.phase, 10);
});

test('a valid W3C trace context is continued and echoed', async () => {
  const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
  const parentSpan = '00f067aa0ba902b7';
  const response = await fetch(`${stack.gateway.url}/healthz`, {
    headers: { traceparent: `00-${traceId}-${parentSpan}-01` },
  });
  assert.equal(response.status, 200);
  const returned = response.headers.get('traceparent');
  assert.ok(returned, 'the gateway returns a traceparent');
  const match = /^00-([0-9a-f]{32})-([0-9a-f]{16})-01$/.exec(returned!);
  assert.ok(match, `valid traceparent format, got ${returned}`);
  assert.equal(match![1], traceId, 'the inbound trace id is preserved');
  assert.notEqual(match![2], parentSpan, 'a new span id is issued');

  const invalid = await fetch(`${stack.gateway.url}/healthz`, {
    headers: { traceparent: 'garbage' },
  });
  const invalidTrace = invalid.headers.get('traceparent');
  assert.ok(invalidTrace);
  assert.notEqual(invalidTrace, 'garbage');
  assert.match(invalidTrace!, /^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
});

test('metrics are authenticated, scoped and expose request and decision counters', async () => {
  const anonymous = await fetch(`${stack.gateway.url}/v1/admin/metrics`);
  assert.equal(anonymous.status, 401);

  const issued = await stack.admin('/v1/admin/admin-credentials', {
    method: 'POST',
    body: JSON.stringify({ admin_id: 'admin_metrics_reader', scopes: ['metrics:read'] }),
  });
  assert.equal(issued.status, 201);
  const token = ((await issued.json()) as { token: string }).token;

  const forbidden = await fetch(`${stack.gateway.url}/v1/admin/metrics`, {
    headers: { authorization: `Bearer ${token}`, 'x-forwarded-for': '198.51.100.9' },
  });
  assert.equal(forbidden.status, 200);

  const policyForbidden = await fetch(`${stack.gateway.url}/v1/admin/policy`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(policyForbidden.status, 403, 'metrics:read does not grant policy:read');

  const before = await fetch(`${stack.gateway.url}/v1/admin/metrics`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(before.status, 200);
  const beforeBody = (await before.json()) as {
    requests_total: number;
    decisions_total: number;
    decisions_by_reason: Record<string, number>;
  };

  const blocked = await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  assert.equal(blocked.status, 403);
  const allowed = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'));
  assert.equal(allowed.status, 200);

  const afterResponse = await fetch(`${stack.gateway.url}/v1/admin/metrics`, {
    headers: { authorization: `Bearer ${token}` },
  });
  const afterBody = (await afterResponse.json()) as {
    requests_total: number;
    decisions_total: number;
    decisions_by_reason: Record<string, number>;
    requests_by_status: Record<string, number>;
  };
  assert.ok(afterBody.requests_total >= beforeBody.requests_total + 2);
  assert.equal(afterBody.decisions_total, beforeBody.decisions_total + 2);
  assert.ok((afterBody.decisions_by_reason.TASK_DRAFT_ONLY ?? 0) >= 1);
  assert.ok((afterBody.decisions_by_reason.EXECUTED ?? 0) >= 1);
  assert.ok((afterBody.requests_by_status['4xx'] ?? 0) >= 1);
  assert.ok((afterBody.requests_by_status['2xx'] ?? 0) >= 1);

  const prometheus = await fetch(`${stack.gateway.url}/v1/admin/metrics/prometheus`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(prometheus.status, 200);
  assert.match(prometheus.headers.get('content-type') ?? '', /text\/plain/);
  const text = await prometheus.text();
  assert.match(text, /aeg_requests_total \d+/);
  assert.match(text, /aeg_decisions_total \d+/);
  assert.match(text, /aeg_decisions_by_reason\{reason="TASK_DRAFT_ONLY"\} \d+/);
});

test('an enforcement audit event carries the trace id and a policy version', async () => {
  const traceId = '9af765e3a1d24e7f8c2b4d5e6f708192';
  const response = await fetch(`${stack.gateway.url}/v1/tools/send_email`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${stack.key}`,
      'content-type': 'application/json',
      'idempotency-key': 'idem_phase13_trace_001',
      traceparent: `00-${traceId}-00f067aa0ba902b7-01`,
    },
    body: JSON.stringify(sendRequest(stack.permissionIds.draft, 'task_draft')),
  });
  assert.equal(response.status, 403);
  const responseTrace = response.headers.get('traceparent');
  assert.ok(responseTrace?.includes(traceId));
  const body = (await response.json()) as { event_id: string };

  const audit = await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=200');
  const events = ((await audit.json()) as {
    events: Array<{
      event_id: string;
      details: Record<string, unknown> | null;
      policy_id: string;
      policy_version: string;
    }>;
  }).events;
  const event = events.find((candidate) => candidate.event_id === body.event_id);
  assert.ok(event);
  assert.equal(event!.details?.trace_id, traceId);
  assert.equal(event!.policy_id, 'aeg.cedar.send_email');
  assert.match(event!.policy_version, /^cedar-4\.\d+\.\d+-[a-f0-9]{16}$/);
});
