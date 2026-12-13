import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';

import {
  CEDAR_LANG_VERSION,
  CEDAR_VERSION,
  CedarPolicyEngine,
  POLICY_ID,
  POLICY_VERSION,
  activePolicyInfo,
  evaluateSendEmail,
} from '../src/policy/cedar.ts';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

const IDS = {
  org_id: 'org_test',
  agent_id: 'agent_test',
  task_id: 'task_send',
};

test('the policy is evaluated by the official Cedar engine', () => {
  assert.match(CEDAR_VERSION, /^4\./, 'cedar-wasm 4.x is loaded');
  assert.match(CEDAR_LANG_VERSION, /^4\./, 'the Cedar language version is reported');
  assert.equal(POLICY_ID, 'aeg.cedar.send_email');
  assert.match(POLICY_VERSION, /^cedar-4\.\d+\.\d+-[a-f0-9]{16}$/);
  const info = activePolicyInfo();
  assert.ok(info.policies.includes('permit'), 'the active policy contains a real Cedar permit');
  assert.ok(info.policies.includes('Aeg::Action'), 'the policy references a Cedar action');
});

test('send_allowed is permitted by Cedar and draft_only is denied by default', () => {
  const allowed = evaluateSendEmail({ ...IDS, permission: 'send_allowed' });
  assert.equal(allowed.decision, 'ALLOW');
  assert.equal(allowed.reason_code, 'CEDAR_ALLOW');

  const draft = evaluateSendEmail({ ...IDS, permission: 'draft_only' });
  assert.equal(draft.decision, 'BLOCK');
  assert.equal(draft.reason_code, 'TASK_DRAFT_ONLY');

  const unknown = evaluateSendEmail({ ...IDS, permission: 'not_a_permission' as 'send_allowed' });
  assert.equal(unknown.decision, 'BLOCK');
  assert.equal(unknown.reason_code, 'PERMISSION_UNKNOWN');
});

test('Cedar deny-by-default holds when no permit matches', () => {
  const schema = activePolicyInfo().schema;
  const engine = new CedarPolicyEngine(schema, '// no permits\n', 'test.empty');
  const outcome = engine.evaluate({ ...IDS, permission: 'send_allowed' });
  assert.equal(outcome.decision, 'BLOCK');
  assert.equal(outcome.reason_code, 'CEDAR_DENY');
  assert.equal(engine.authorize({ ...IDS, permission: 'send_allowed' }).decision, 'deny');
});

test('a policy that does not validate against the schema is rejected at startup', () => {
  const schema = activePolicyInfo().schema;
  assert.throws(
    () => new CedarPolicyEngine(schema, 'permit(principal, action, resource) when { nonsense };', 'test.invalid'),
    /Cedar policy (set is invalid|does not validate)/,
  );
  assert.throws(
    () => new CedarPolicyEngine(schema, 'permit(principal is Aeg::Robot, action, resource);', 'test.undeclared-type'),
    /Cedar policy/,
  );
  assert.throws(() => new CedarPolicyEngine({ Aeg: { entityTypes: {} } } as never, 'permit(principal, action, resource);'), /Cedar schema is invalid/);
});

test('policy version is content-addressed and changes with the policy', () => {
  const schema = activePolicyInfo().schema;
  const a = new CedarPolicyEngine(schema, 'permit(principal, action, resource);', 'test.version');
  const b = new CedarPolicyEngine(schema, 'permit(principal, action, resource);', 'test.version');
  const c = new CedarPolicyEngine(
    schema,
    'permit(principal, action, resource) when { context.permission == "send_allowed" };',
    'test.version',
  );
  assert.equal(a.policyVersion, b.policyVersion);
  assert.notEqual(a.policyVersion, c.policyVersion);
});

test('the simulation API evaluates a case set with real Cedar decisions', () => {
  const schema = activePolicyInfo().schema;
  const engine = new CedarPolicyEngine(schema, activePolicyInfo().policies, 'test.simulate');
  const results = engine.simulate([
    { ...IDS, permission: 'send_allowed', label: 'allowed' },
    { ...IDS, permission: 'draft_only', label: 'draft' },
    { ...IDS, permission: 'anything_else', label: 'unknown' },
  ]);
  assert.deepEqual(
    results.map((entry) => [entry.label, entry.decision, entry.reason_code]),
    [
      ['allowed', 'allow', 'CEDAR_ALLOW'],
      ['draft', 'deny', 'TASK_DRAFT_ONLY'],
      ['unknown', 'deny', 'PERMISSION_UNKNOWN'],
    ],
  );
});

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('the active Cedar policy is exposed to scoped administrators only', async () => {
  const anonymous = await fetch(`${stack.gateway.url}/v1/admin/policy`);
  assert.equal(anonymous.status, 401);

  const response = await stack.admin('/v1/admin/policy');
  assert.equal(response.status, 200);
  const body = (await response.json()) as {
    policy_id: string;
    policy_version: string;
    cedar_version: string;
    policies: string;
  };
  assert.equal(body.policy_id, POLICY_ID);
  assert.equal(body.policy_version, POLICY_VERSION);
  assert.equal(body.cedar_version, CEDAR_VERSION);
  assert.ok(body.policies.includes('permit'));

  const issued = await stack.admin('/v1/admin/admin-credentials', {
    method: 'POST',
    body: JSON.stringify({ admin_id: 'admin_policy_reader', scopes: ['policy:read'] }),
  });
  assert.equal(issued.status, 201);
  const token = ((await issued.json()) as { token: string }).token;

  const scoped = await fetch(`${stack.gateway.url}/v1/admin/policy`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(scoped.status, 200);
  const forbidden = await fetch(`${stack.gateway.url}/v1/admin/coverage`, {
    headers: { authorization: `Bearer ${token}` },
  });
  assert.equal(forbidden.status, 403);
});

test('an enforcement decision records the Cedar policy id and content version', async () => {
  const response = await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  assert.equal(response.status, 403);
  const body = (await response.json()) as { event_id: string; reason_code: string };
  assert.equal(body.reason_code, 'TASK_DRAFT_ONLY');

  const audit = await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=200');
  assert.equal(audit.status, 200);
  const events = ((await audit.json()) as {
    events: Array<{ event_id: string; policy_id: string; policy_version: string; decision: string }>;
  }).events;
  const event = events.find((candidate) => candidate.event_id === body.event_id);
  assert.ok(event, 'the decision has an audit event');
  assert.equal(event.policy_id, POLICY_ID);
  assert.equal(event.policy_version, POLICY_VERSION);
  assert.equal(event.decision, 'BLOCK');
});
