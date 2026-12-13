import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { Agent } from '../src/types.ts';
import type { GatewayConfig } from '../src/config.ts';
import type { PermissionPayload, SignedPermission } from '../src/permissions/types.ts';
import {
  buildPermissionPayload,
  generateIssuerKeyPair,
  issuePermission,
  publicKeysEnv,
  type IssuePermissionInput,
  type IssuerKeyPair,
} from '../src/permissions/issuer.ts';
import { generateToken, hashToken } from '../src/identity/tokens.ts';
import { startNodeScript, type ChildHandle } from '../src/dev/harness.ts';

/**
 * Windows can briefly keep PGlite files open after the child exits. Retrying is
 * required for cleanup; a leaked temp directory must not fail a security test.
 */
async function removeTestDir(path: string): Promise<void> {
  try {
    await rm(path, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
  } catch (error) {
    if (process.env.AEG_TEST_STRICT_CLEANUP === '1') throw error;
    console.warn(`warning: unable to remove test directory ${path}: ${String(error)}`);
  }
}

export interface TestStack {
  gateway: ChildHandle;
  gmail: ChildHandle;
  key: string;
  adminKey: string;
  gmailToken: string;
  credentialPepper: string;
  credentialId: string;
  dataDir: string;
  config: GatewayConfig;
  agent: Agent;
  issuer: IssuerKeyPair;
  publicKeysJson: string;
  permissionIds: {
    draft: string;
    send: string;
    expired: string;
    revoked: string;
    otherAgent: string;
    otherOrg: string;
    exhausted: string;
  };
  signed: {
    draft: SignedPermission;
    send: SignedPermission;
  };
  issue: (overrides: Partial<IssuePermissionInput>) => SignedPermission;
  register: (signed: SignedPermission) => Promise<Response>;
  call: (
    tool: string,
    body: unknown,
    options?: {
      key?: string | null;
      contentType?: string;
      rawBody?: string;
      idempotencyKey?: string | null;
    },
  ) => Promise<Response>;
  mcp: (
    method: string,
    params?: unknown,
    options?: { key?: string | null; idempotencyKey?: string | null; id?: string | number | null },
  ) => Promise<Response>;
  admin: (path: string, init?: RequestInit) => Promise<Response>;
  adminJson: (path: string, method: 'POST' | 'GET', body?: unknown) => Promise<Response>;
  stats: () => Promise<{
    authorizedSendRequests: number;
    rejectedRequests: number;
    messages: Array<{ id: string; to: string[]; subject: string }>;
  }>;
  stopGateway: () => Promise<void>;
  stop: () => Promise<void>;
}

export async function startStack(
  options: { gmailMode?: string; env?: Record<string, string> } = {},
): Promise<TestStack> {
  const dir = await mkdtemp(join(tmpdir(), 'aeg-test-'));
  const dataDir = join(dir, 'pglite');
  const credentialPepper = `${randomUUID()}${randomUUID()}`;
  const credentialId = randomUUID();
  const { token: key } = generateToken('aeg', credentialId);
  const { token: adminKey } = generateToken('adm');
  const gmailToken = `test-gmail-token-${randomUUID()}`;
  const issuer = generateIssuerKeyPair('test-issuer-1');
  const publicKeysJson = publicKeysEnv([issuer]);

  const agent: Agent = {
    agent_id: 'agent_test',
    org_id: 'org_test',
    name: 'Test Agent',
    active: true,
    credential_id: credentialId,
    scopes: ['tools:send_email'],
    allowed_ips: [],
    auth_method: 'bearer',
  };

  const agentPath = join(dir, 'agents.json');
  await writeFile(
    agentPath,
    JSON.stringify([
      {
        agent_id: agent.agent_id,
        org_id: agent.org_id,
        name: agent.name,
        active: true,
        allowed_ips: [],
        credentials: [
          {
            credential_id: credentialId,
            key_hash: hashToken(key, credentialPepper),
            scopes: ['tools:send_email'],
            signing_public_key: null,
            expires_at: null,
          },
        ],
      },
    ]),
    'utf8',
  );

  const gmail = await startNodeScript('src/gmailMock.ts', {
    GMAIL_PORT: '0',
    GMAIL_HOST: '127.0.0.1',
    GMAIL_MOCK_TOKEN: gmailToken,
    GMAIL_MOCK_MODE: options.gmailMode ?? 'ok',
    DEV_CONTROL: '1',
  });

  const config: GatewayConfig = {
    host: '127.0.0.1',
    port: 0,
    appEnv: 'test',
    production: false,
    gmailMockUrl: gmail.url,
    gmailCredential: gmailToken,
    credentialPepper,
    credentialPepperPrevious: null,
    agentRegistryPath: agentPath,
    integrationsPath: './config/integrations.json',
    databaseUrl: null,
    pgliteDataDir: dataDir,
    adminBootstrapToken: adminKey,
    adminBootstrapScopes: ['*'],
    adminBootstrapOrgId: null,
    adminBootstrapExpiresInSeconds: 24 * 60 * 60,
    adminRateLimitPerMinute: 120,
    adminAuthFailureLimitPerMinute: 10,
    rateLimitBackend: 'memory',
    // High in tests so unrelated negative-auth cases sharing 127.0.0.1 cannot
    // trip the limiter and turn a later valid request into a 429.
    agentAuthFailureLimitPerMinute: 10_000,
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
  };

  let gateway: ChildHandle;
  try {
    gateway = await startNodeScript('src/server.ts', {
      GATEWAY_PORT: '0',
      GATEWAY_HOST: '127.0.0.1',
      GMAIL_MOCK_URL: gmail.url,
      GMAIL_MOCK_TOKEN: gmailToken,
      CREDENTIAL_PEPPER: credentialPepper,
      AGENT_REGISTRY_PATH: agentPath,
      INTEGRATIONS_PATH: './config/integrations.json',
      PERMISSION_PUBLIC_KEYS: publicKeysJson,
      PGLITE_DATA_DIR: dataDir,
      ADMIN_BOOTSTRAP_TOKEN: adminKey,
      ADMIN_BOOTSTRAP_SCOPES: '*',
      GATEWAY_DEV_CONTROL: '1',
      MAX_BODY_BYTES: '65536',
      ADMIN_KEY: '',
      AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE: '10000',
      ...(options.env ?? {}),
    });
  } catch (error) {
    await gmail.stop();
    await removeTestDir(dir);
    throw error;
  }

  const future = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const recentlyIssued = new Date(Date.now() - 60 * 60 * 1000);
  const recentlyExpired = new Date(Date.now() - 30 * 60 * 1000);

  const issue = (overrides: Partial<IssuePermissionInput>): SignedPermission => {
    const base: IssuePermissionInput = {
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_send',
      permission: 'send_allowed',
      key_id: issuer.key_id,
      expires_at: future,
      max_uses: 20,
    };
    return issuePermission(buildPermissionPayload({ ...base, ...overrides }), issuer.private_key_pem);
  };

  const signedDraft = issue({ task_id: 'task_draft', permission: 'draft_only' });
  const signedSend = issue({ task_id: 'task_send', permission: 'send_allowed', max_uses: 20 });
  const signedExpired = issue({
    task_id: 'task_expired',
    permission: 'send_allowed',
    issued_at: recentlyIssued,
    expires_at: recentlyExpired,
  });
  const signedRevoked = issue({ task_id: 'task_revoked', permission: 'send_allowed' });
  const signedOtherAgent = issue({ task_id: 'task_other_agent', agent_id: 'agent_other' });
  const signedOtherOrg = issue({ task_id: 'task_other_org', org_id: 'org_other' });
  const signedExhausted = issue({ task_id: 'task_exhausted', permission: 'send_allowed', max_uses: 1 });

  const admin = (path: string, init: RequestInit = {}): Promise<Response> =>
    fetch(`${gateway.url}${path}`, {
      ...init,
      headers: {
        authorization: `Bearer ${adminKey}`,
        ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(init.headers as Record<string, string> | undefined),
      },
    });

  const register = async (signed: SignedPermission): Promise<Response> =>
    admin('/v1/admin/permissions', { method: 'POST', body: JSON.stringify(signed) });

  const adminJson = (path: string, method: 'POST' | 'GET', body?: unknown): Promise<Response> =>
    admin(path, {
      method,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });

  try {
    for (const signed of [
      signedDraft,
      signedSend,
      signedExpired,
      signedRevoked,
      signedOtherAgent,
      signedOtherOrg,
      signedExhausted,
    ]) {
      const response = await register(signed);
      if (response.status !== 201 && response.status !== 200) {
        throw new Error(`Failed to register test permission: HTTP ${response.status} ${await response.text()}`);
      }
    }

    const revoke = await adminJson(`/v1/admin/permissions/${signedRevoked.payload.permission_id}/revoke`, 'POST');
    if (revoke.status !== 200) {
      throw new Error(`Failed to revoke test permission: HTTP ${revoke.status} ${await revoke.text()}`);
    }
  } catch (error) {
    await gateway.stop();
    await gmail.stop();
    await removeTestDir(dir);
    throw error;
  }

  const call: TestStack['call'] = (tool, body, callOptions = {}) => {
    const headers: Record<string, string> = {
      'content-type': callOptions.contentType ?? 'application/json',
    };
    const callKey = callOptions.key === undefined ? key : callOptions.key;
    if (callKey !== null) headers.authorization = `Bearer ${callKey}`;
    const idempotencyKey =
      callOptions.idempotencyKey === undefined ? `idem_${randomUUID()}` : callOptions.idempotencyKey;
    if (idempotencyKey !== null) headers['idempotency-key'] = idempotencyKey;
    return fetch(`${gateway.url}/v1/tools/${tool}`, {
      method: 'POST',
      headers,
      body: callOptions.rawBody ?? JSON.stringify(body),
    });
  };

  const mcp: TestStack['mcp'] = (method, params, callOptions = {}) => {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    const callKey = callOptions.key === undefined ? key : callOptions.key;
    if (callKey !== null) headers.authorization = `Bearer ${callKey}`;
    const idempotencyKey =
      callOptions.idempotencyKey === undefined ? `idem_${randomUUID()}` : callOptions.idempotencyKey;
    if (idempotencyKey !== null) headers['idempotency-key'] = idempotencyKey;
    return fetch(`${gateway.url}/v1/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: callOptions.id === undefined ? `rpc_${randomUUID()}` : callOptions.id,
        method,
        ...(params === undefined ? {} : { params }),
      }),
    });
  };

  const stats: TestStack['stats'] = async () => {
    const response = await fetch(`${gmail.url}/_stats`);
    return (await response.json()) as Awaited<ReturnType<TestStack['stats']>>;
  };

  const stopGateway = async (): Promise<void> => {
    await gateway.stop();
  };

  let stopped = false;
  const stop = async (): Promise<void> => {
    if (stopped) return;
    stopped = true;
    await gateway.stop();
    await gmail.stop();
    await removeTestDir(dir);
  };

  return {
    gateway,
    gmail,
    key,
    adminKey,
    gmailToken,
    credentialPepper,
    credentialId,
    dataDir,
    config,
    agent,
    issuer,
    publicKeysJson,
    permissionIds: {
      draft: signedDraft.payload.permission_id,
      send: signedSend.payload.permission_id,
      expired: signedExpired.payload.permission_id,
      revoked: signedRevoked.payload.permission_id,
      otherAgent: signedOtherAgent.payload.permission_id,
      otherOrg: signedOtherOrg.payload.permission_id,
      exhausted: signedExhausted.payload.permission_id,
    },
    signed: {
      draft: signedDraft,
      send: signedSend,
    },
    issue,
    register,
    call,
    mcp,
    admin,
    adminJson,
    stats,
    stopGateway,
    stop,
  };
}

export function emailBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    to: 'customer@example.com',
    subject: 'Your order',
    body: 'Hello, your order has shipped.',
    ...overrides,
  };
}

export function sendRequest(
  permissionId: string,
  taskId: string,
  args: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    task_id: taskId,
    permission_id: permissionId,
    arguments: emailBody(args),
  };
}

export function permissionPayload(signed: SignedPermission): PermissionPayload {
  return signed.payload;
}
