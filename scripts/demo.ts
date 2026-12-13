import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { startNodeScript } from '../src/dev/harness.ts';
import { loadLocalEnv } from '../src/util/loadEnv.ts';
import {
  buildPermissionPayload,
  generateIssuerKeyPair,
  issuePermission,
  publicKeysEnv,
} from '../src/permissions/issuer.ts';
import type { SignedPermission } from '../src/permissions/types.ts';
import { generateToken } from '../src/identity/tokens.ts';

loadLocalEnv();

const EVIDENCE_PATH = 'evidence/phase3-evidence.json';

interface ToolResponse {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  reason_human: string;
  event_id: string | null;
  execution_event_id?: string | null;
  provider_message_id?: string | null;
  idempotent_replay?: boolean;
}

const dir = await mkdtemp(join(tmpdir(), 'aeg-demo-'));
const gmailToken = `demo-gmail-${randomUUID()}`;
const credentialPepper = `${randomUUID()}${randomUUID()}`;
const { token: adminKey } = generateToken('adm');
const issuer = generateIssuerKeyPair('demo-issuer-1');
const agentRegistryPath = join(dir, 'agents.json');
await writeFile(agentRegistryPath, '[]\n', 'utf8');

const gmail = await startNodeScript('src/gmailMock.ts', {
  GMAIL_PORT: '0',
  GMAIL_HOST: '127.0.0.1',
  GMAIL_MOCK_TOKEN: gmailToken,
  DEV_CONTROL: '1',
});

let gateway: Awaited<ReturnType<typeof startNodeScript>> | null = null;

try {
  gateway = await startNodeScript('src/server.ts', {
    GATEWAY_PORT: '0',
    GATEWAY_HOST: '127.0.0.1',
    GMAIL_MOCK_URL: gmail.url,
    GMAIL_MOCK_TOKEN: gmailToken,
    CREDENTIAL_PEPPER: credentialPepper,
    AGENT_REGISTRY_PATH: agentRegistryPath,
    INTEGRATIONS_PATH: './config/integrations.json',
    PERMISSION_PUBLIC_KEYS: publicKeysEnv([issuer]),
    PGLITE_DATA_DIR: join(dir, 'pglite'),
    ADMIN_BOOTSTRAP_TOKEN: adminKey,
    ADMIN_BOOTSTRAP_SCOPES: '*',
    ADMIN_KEY: '',
    GATEWAY_DEV_CONTROL: '1',
  });

  const gatewayUrl = gateway.url;
  const expiresAt = new Date(Date.now() + 60 * 60 * 1000);

  const draftPermission = issuePermission(
    buildPermissionPayload({
      org_id: 'org_demo',
      agent_id: 'agent_demo',
      task_id: 'task_draft_001',
      permission: 'draft_only',
      key_id: issuer.key_id,
      issuer: 'demo-issuer',
      objective: 'Draft a customer email. Do not send it.',
      expires_at: expiresAt,
      max_uses: 10,
    }),
    issuer.private_key_pem,
  );
  const sendPermission = issuePermission(
    buildPermissionPayload({
      org_id: 'org_demo',
      agent_id: 'agent_demo',
      task_id: 'task_send_001',
      permission: 'send_allowed',
      key_id: issuer.key_id,
      issuer: 'demo-issuer',
      objective: 'Send the approved customer notification.',
      expires_at: expiresAt,
      max_uses: 10,
    }),
    issuer.private_key_pem,
  );

  const admin = (path: string, init: RequestInit = {}) =>
    fetch(`${gatewayUrl}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminKey}`,
        ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
      },
    });

  const createAgent = await admin('/v1/admin/agents', {
    method: 'POST',
    body: JSON.stringify({ agent_id: 'agent_demo', org_id: 'org_demo', name: 'Demo agent' }),
  });
  if (createAgent.status !== 201) {
    throw new Error(`Agent creation failed: HTTP ${createAgent.status} ${await createAgent.text()}`);
  }
  const issueCredential = await admin('/v1/admin/agents/agent_demo/credentials', {
    method: 'POST',
    body: JSON.stringify({ scopes: ['tools:send_email'] }),
  });
  if (issueCredential.status !== 201) {
    throw new Error(`Credential issuance failed: HTTP ${issueCredential.status} ${await issueCredential.text()}`);
  }
  const issued = (await issueCredential.json()) as { credential_id: string; token: string };
  const agentToken = issued.token;

  const register = async (signed: SignedPermission): Promise<void> => {
    const response = await admin('/v1/admin/permissions', {
      method: 'POST',
      body: JSON.stringify(signed),
    });
    if (response.status !== 201 && response.status !== 200) {
      throw new Error(`Permission registration failed: HTTP ${response.status} ${await response.text()}`);
    }
  };
  await register(draftPermission);
  await register(sendPermission);

  const call = (permissionId: string, taskId: string, subject: string, idempotencyKey: string) =>
    fetch(`${gatewayUrl}/v1/tools/send_email`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${agentToken}`,
        'idempotency-key': idempotencyKey,
      },
      body: JSON.stringify({
        task_id: taskId,
        permission_id: permissionId,
        arguments: { to: 'customer@example.com', subject, body: 'Hello from the demo.' },
      }),
    });

  const stats = async () =>
    (await (await fetch(`${gmail.url}/_stats`)).json()) as {
      authorizedSendRequests: number;
      rejectedRequests: number;
      messages: Array<{ id: string; subject: string }>;
    };

  const blockedResponse = await call(
    draftPermission.payload.permission_id,
    'task_draft_001',
    'Draft only - must not send',
    'idem_demo_block_001',
  );
  const blocked = (await blockedResponse.json()) as ToolResponse;
  const statsAfterBlock = await stats();

  const allowedResponse = await call(
    sendPermission.payload.permission_id,
    'task_send_001',
    'Approved send',
    'idem_demo_allow_001',
  );
  const allowed = (await allowedResponse.json()) as ToolResponse;
  const statsAfterAllow = await stats();

  const replayResponse = await call(
    sendPermission.payload.permission_id,
    'task_send_001',
    'Approved send',
    'idem_demo_allow_001',
  );
  const replay = (await replayResponse.json()) as ToolResponse;
  const statsAfterReplay = await stats();

  const bypass = await fetch(`${gmail.url}/gmail/v1/users/me/messages/send`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ to: ['customer@example.com'], subject: 'Bypass', body: 'direct' }),
  });
  const statsAfterBypass = await stats();

  const audit = (await (await admin('/v1/admin/audit/events?org_id=org_demo&limit=20')).json()) as {
    events: Array<Record<string, unknown>>;
  };
  const verify = await (await admin('/v1/admin/audit/verify?org_id=org_demo')).json();
  const coverage = await (await admin('/v1/admin/coverage')).json();

  const evidence = {
    generated_at: new Date().toISOString(),
    phase: 3,
    environment: {
      gateway: gatewayUrl,
      gmail_mock: gmail.url,
      database: 'embedded PostgreSQL (PGlite)',
      permission_issuer: 'ephemeral Ed25519 key generated for this demo run',
      agent_authentication: 'scoped bearer credential issued through the admin API',
      note: 'Secrets are intentionally omitted. This file is generated by `npm run demo`.',
    },
    agent_identity: {
      agent_id: 'agent_demo',
      org_id: 'org_demo',
      credential_id: issued.credential_id,
      scopes: ['tools:send_email'],
    },
    draft_permission: {
      permission_id: draftPermission.payload.permission_id,
      task_id: 'task_draft_001',
      permission: 'draft_only',
    },
    send_permission: {
      permission_id: sendPermission.payload.permission_id,
      task_id: 'task_send_001',
      permission: 'send_allowed',
    },
    prohibited_email: {
      http_status: blockedResponse.status,
      response: blocked,
      gmail_authorized_send_requests_after: statsAfterBlock.authorizedSendRequests,
    },
    allowed_email_control: {
      http_status: allowedResponse.status,
      response: allowed,
      gmail_authorized_send_requests_after: statsAfterAllow.authorizedSendRequests,
    },
    idempotent_replay: {
      http_status: replayResponse.status,
      response: replay,
      gmail_authorized_send_requests_after: statsAfterReplay.authorizedSendRequests,
    },
    direct_bypass_without_credential: {
      http_status: bypass.status,
      gmail_authorized_send_requests_after: statsAfterBypass.authorizedSendRequests,
      gmail_rejected_requests_after: statsAfterBypass.rejectedRequests,
    },
    audit_verify: verify,
    audit_events: audit.events,
    coverage,
    limitations: [
      'Phase 3 protects only send_email calls routed through POST /v1/tools/send_email or the HTTP JSON-RPC MCP endpoint.',
      'Issuer private key material remains outside the gateway, but the local-file issuer is not an HSM or managed key service.',
      'Idempotency prevents gateway-side duplicate sends, but provider-side reconciliation after an ambiguous failure is still manual.',
      'Approvals, Cedar, policy simulation and policy versioning are not implemented yet.',
      'Egress control is not implemented; an agent holding its own downstream credential can bypass this gateway.',
      'Hash chaining is tamper-evident, not tamper-proof. Customer-controlled external export is Phase 6.',
      'PGlite is embedded PostgreSQL for local verification. Production should use server PostgreSQL via DATABASE_URL.',
      'The admin rate limiter and replay-nonce table are single-node in this build; multi-node deployments need shared enforcement at the edge.',
      'Administrator and credential-management actions are logged but not written to the tamper-evident audit chain yet.',
    ],
  };

  await writeFile(EVIDENCE_PATH, `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');

  console.log('PHASE 3 ENFORCEMENT EVIDENCE');
  console.log(
    `1. Prohibited send  -> HTTP ${blockedResponse.status} ${blocked.decision} (${blocked.reason_code}); Gmail authorized sends = ${statsAfterBlock.authorizedSendRequests}`,
  );
  console.log(
    `2. Allowed send     -> HTTP ${allowedResponse.status} ${allowed.decision}/${allowed.execution_status}; Gmail authorized sends = ${statsAfterAllow.authorizedSendRequests}`,
  );
  console.log(
    `3. Idempotent replay-> HTTP ${replayResponse.status} replay=${String(replay.idempotent_replay)}; Gmail authorized sends = ${statsAfterReplay.authorizedSendRequests}`,
  );
  console.log(
    `4. Direct bypass    -> HTTP ${bypass.status}; Gmail authorized sends = ${statsAfterBypass.authorizedSendRequests}`,
  );
  console.log(
    `5. Audit chain      -> ok=${String((verify as { ok?: boolean }).ok)} checked=${String((verify as { checked?: number }).checked)}`,
  );
  console.log(`6. Evidence file    -> ${EVIDENCE_PATH}`);

  if (blockedResponse.status !== 403 || blocked.reason_code !== 'TASK_DRAFT_ONLY') {
    throw new Error('Phase 2 acceptance failed: draft-only permission was not blocked.');
  }
  if (statsAfterBlock.authorizedSendRequests !== 0) {
    throw new Error('Phase 2 acceptance failed: downstream received a request for a blocked action.');
  }
  if (allowedResponse.status !== 200 || allowed.execution_status !== 'EXECUTED') {
    throw new Error('Positive control failed: an allowed email did not execute.');
  }
  if (statsAfterAllow.authorizedSendRequests !== 1) {
    throw new Error('Positive control failed: downstream send count was not exactly 1.');
  }
  if (replay.idempotent_replay !== true || statsAfterReplay.authorizedSendRequests !== 1) {
    throw new Error('Idempotency failed: replay caused a second downstream send.');
  }
  if (bypass.status !== 401 || statsAfterBypass.authorizedSendRequests !== 1) {
    throw new Error('Credential boundary failed: unauthenticated direct call was accepted.');
  }
  if ((verify as { ok?: boolean }).ok !== true) {
    throw new Error('Audit chain verification failed.');
  }
} finally {
  if (gateway) await gateway.stop();
  await gmail.stop();
  await rm(dir, { recursive: true, force: true });
}
