import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Agent, AuditEvent, RiskLevel, SendEmailArgs } from './types.ts';
import type { GatewayConfig } from './config.ts';
import type { Database } from './db/database.ts';
import type { AuditStore } from './audit/store.ts';
import type { AdminAuditStore } from './audit/adminStore.ts';
import type { ReconciliationService } from './reconciliation/service.ts';
import type { PermissionStore } from './permissions/store.ts';
import type { OperationStore } from './idempotency/operations.ts';
import type { IntegrationCoverage } from './coverage/registry.ts';
import type { EnforcementService } from './enforcement/service.ts';
import type { AgentStore, AgentAuthResult } from './identity/agentStore.ts';
import type { AdminStore } from './identity/adminStore.ts';
import type { IssuerKeyStore } from './permissions/keyring.ts';
import type { NonceStore } from './identity/nonces.ts';
import type { SupervisionStore } from './supervision/store.ts';
import type { ApprovalStore } from './approvals/store.ts';
import { extractBearer } from './auth/agentAuth.ts';
import {
  parseSignatureAuthorization,
  verifyRequestSignature,
} from './identity/requestSignature.ts';
import { hasScope } from './identity/tokens.ts';
import type { RateLimiter } from './security/rateLimit.ts';
import {
  validateIdempotencyKey,
  ValidationError,
} from './validation.ts';
import type { NormalizedInvocation } from './tools/contract.ts';
import { createGatewayToolManifest } from './tools/sendEmail.ts';
import type { ToolManifest } from './tools/manifest.ts';
import { appendDecisionAudit } from './enforcement/audit.ts';
import { randomBytes } from 'node:crypto';
import { handleAdmin, type AdminDeps } from './admin/router.ts';
import { renderAdminConsole } from './admin/console.ts';
import { applySecurityHeaders, HttpError, readJsonBody, sendJson } from './util/http.ts';
import { sha256Hex } from './util/hash.ts';
import { clientIp, isSecureRequest, isTrustedProxy } from './security/requestTransport.ts';
import { decisionKeyInfo, type DecisionSigner } from './security/decisionSigning.ts';
import { MetricsRegistry, startTrace } from './observability/telemetry.ts';

export interface GatewayDeps {
  config: GatewayConfig;
  agents: AgentStore;
  admins: AdminStore;
  audit: AuditStore;
  adminAudit: AdminAuditStore;
  db: Database;
  service: EnforcementService;
  permissions: PermissionStore;
  operations: OperationStore;
  integrations: IntegrationCoverage[];
  issuerKeys: IssuerKeyStore;
  nonces: NonceStore;
  rateLimiter: RateLimiter;
  reconciliation: ReconciliationService;
  /** Optional Phase 8 stores. Without them supervision is inert. */
  supervision?: SupervisionStore;
  approvals?: ApprovalStore;
  /** Signs every enforcement decision so a configured SDK can verify it. */
  decisionSigner?: DecisionSigner;
  /** In-process request/decision metrics. Defaults to a private registry. */
  metrics?: MetricsRegistry;
  /** Versioned, deny-by-default tool registry. Defaults to the built-in manifest. */
  tools?: ToolManifest;
  now?: () => Date;
  log?: (level: 'info' | 'warn' | 'error', message: string, fields?: Record<string, unknown>) => void;
}

export type GatewayHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>;

const TOOL_PATH_RE = /^\/v1\/tools\/([a-z][a-z0-9_]{0,63})$/;
const TASK_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export function createGatewayHandler(deps: GatewayDeps): GatewayHandler {
  const now = deps.now ?? (() => new Date());
  const log = deps.log ?? defaultLog;
  const tools = deps.tools ?? createGatewayToolManifest();
  const metrics = deps.metrics ?? new MetricsRegistry();

  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const startedAt = performance.now();
    const trace = startTrace(
      typeof req.headers.traceparent === 'string' ? req.headers.traceparent : undefined,
    );
    res.setHeader('traceparent', trace.traceparent);
    res.on('finish', () => metrics.recordRequest(res.statusCode, performance.now() - startedAt));
    applySecurityHeaders(res, { hsts: isSecureRequest(req, deps.config) });

    // When TLS termination is delegated to a proxy, refuse direct connections
    // that bypass it. Otherwise the plaintext listener would still be reachable
    // inside the private network.
    if (
      deps.config.trustProxyTlsTermination &&
      deps.config.trustedProxyCidrs.length > 0 &&
      !isTrustedProxy(req, deps.config)
    ) {
      res.setHeader('Connection', 'close');
      sendJson(res, 403, { error: 'UNTRUSTED_PROXY' });
      return;
    }

    const url = new URL(req.url ?? '/', 'http://gateway.local');
    const path = url.pathname;

    if (path === '/healthz' && req.method === 'GET') {
      sendJson(res, 200, { status: 'ok', service: 'ai-enforcement-gateway', phase: 10 });
      return;
    }

    if (path === '/readyz' && req.method === 'GET') {
      try {
        await deps.db.ping();
        sendJson(res, 200, { status: 'ready' });
      } catch {
        sendJson(res, 503, { status: 'not_ready' });
      }
      return;
    }

    if (path === '/console') {
      if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
        return;
      }
      const nonce = randomBytes(16).toString('base64');
      const html = renderAdminConsole(nonce);
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Security-Policy',
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      );
      res.end(html);
      return;
    }

    if (path === '/v1/gateway/decision-key') {
      if (req.method !== 'GET') {
        res.setHeader('Allow', 'GET');
        sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
        return;
      }
      if (!deps.decisionSigner) {
        sendJson(res, 404, { error: 'DECISION_SIGNING_NOT_CONFIGURED' });
        return;
      }
      sendJson(res, 200, decisionKeyInfo(deps.decisionSigner));
      return;
    }

    if (path.startsWith('/v1/admin/')) {
      const adminDeps: AdminDeps = {
        config: deps.config,
        audit: deps.audit,
        adminAudit: deps.adminAudit,
        permissions: deps.permissions,
        operations: deps.operations,
        integrations: deps.integrations,
        issuerKeys: deps.issuerKeys,
        agents: deps.agents,
        admins: deps.admins,
        rateLimiter: deps.rateLimiter,
        reconciliation: deps.reconciliation,
        supervision: deps.supervision,
        approvals: deps.approvals,
        metrics,
        db: deps.db,
        now,
        log,
      };
      await handleAdmin(req, res, url, adminDeps);
      return;
    }

    if (path === '/v1/mcp') {
      await handleMcpEndpoint(req, res, deps, now, log, startedAt, tools, metrics, trace);
      return;
    }

    const toolMatch = TOOL_PATH_RE.exec(path);
    if (!toolMatch?.[1]) {
      sendJson(res, 404, { error: 'NOT_FOUND' });
      return;
    }
    const tool = toolMatch[1];

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
      return;
    }

    let agent: Agent;
    let body: { value: unknown; raw: string };
    const scheme = authScheme(req.headers.authorization);

    if (await isAgentAuthRateLimited(deps, req)) {
      sendAgentRateLimited(res);
      return;
    }

    if (scheme === 'signature') {
      // Signed requests cover the body hash, so the body must be read before
      // the signature can be checked. The size cap is applied during the read.
      try {
        body = await readJsonBody(req, deps.config.maxBodyBytes);
      } catch (error) {
        if (!(error instanceof HttpError)) throw error;
        await sendTransportBlock(res, deps, now, log, startedAt, tool, error, null);
        return;
      }
      const auth = await authenticateAgentRequest(req, deps, now, path, body.raw);
      if (!auth.ok) {
        await sendAgentAuthFailure(req, res, deps, now, log, startedAt, tool, auth, sha256Hex(body.raw));
        return;
      }
      agent = auth.agent;
    } else {
      const auth = await authenticateAgentRequest(req, deps, now, path, null);
      if (!auth.ok) {
        await sendAgentAuthFailure(
          req,
          res,
          deps,
          now,
          log,
          startedAt,
          tool,
          auth,
          sha256Hex(`unauthenticated:${tool}`),
        );
        return;
      }
      agent = auth.agent;
      try {
        body = await readJsonBody(req, deps.config.maxBodyBytes);
      } catch (error) {
        if (!(error instanceof HttpError)) throw error;
        await sendTransportBlock(res, deps, now, log, startedAt, tool, error, agent);
        return;
      }
    }

    const inputHash = sha256Hex(body.raw);
    const taskId = extractTaskId(body.value);

    // Deny-by-default: lookup goes through the versioned manifest, not an
    // if/else on a hardcoded tool name.
    const descriptor = tools.get(tool);
    if (descriptor === null) {
      await sendBlocked(res, deps, now, log, {
        statusCode: 403,
        orgId: agent.org_id,
        agentId: agent.agent_id,
        taskId,
        toolName: tool,
        inputHash,
        reasonCode: 'TOOL_NOT_REGISTERED',
        reasonHuman: 'This tool is not registered with the gateway and cannot be executed.',
        riskLevel: 'high',
        details: { stage: 'tool_registration', manifest_version: tools.version },
        startedAt,
      });
      return;
    }

    if (!hasScope(agent.scopes, descriptor.required_scope)) {
      await sendBlocked(res, deps, now, log, {
        statusCode: 403,
        orgId: agent.org_id,
        agentId: agent.agent_id,
        taskId: 'unknown',
        toolName: tool,
        inputHash,
        reasonCode: 'AGENT_SCOPE_DENIED',
        reasonHuman: `The authenticated agent credential is not scoped for ${descriptor.name}.`,
        riskLevel: 'high',
        details: { stage: 'agent_scope', credential_id: agent.credential_id },
        startedAt,
      });
      return;
    }

    let invocation: NormalizedInvocation<SendEmailArgs>;
    let idempotencyKey: string;
    try {
      invocation = descriptor.validate(body.value) as NormalizedInvocation<SendEmailArgs>;
      idempotencyKey = validateIdempotencyKey(headerValue(req.headers['idempotency-key']));
    } catch (error) {
      if (!(error instanceof ValidationError)) throw error;
      await sendBlocked(res, deps, now, log, {
        statusCode: 400,
        orgId: agent.org_id,
        agentId: agent.agent_id,
        taskId,
        toolName: tool,
        inputHash,
        reasonCode: 'INPUT_INVALID',
        reasonHuman: `Request rejected by input validation: ${error.message}`,
        riskLevel: 'low',
        details: { stage: 'input_validation', validation_code: error.code },
        startedAt,
      });
      return;
    }

    if (descriptor.action !== 'send_email') {
      // The manifest is the allow-list. If a registered descriptor has no
      // dispatcher, fail closed rather than silently treating it as allowed.
      await sendBlocked(res, deps, now, log, {
        statusCode: 503,
        orgId: agent.org_id,
        agentId: agent.agent_id,
        taskId: invocation.task_id,
        toolName: tool,
        inputHash,
        reasonCode: 'TOOL_DISPATCH_UNAVAILABLE',
        reasonHuman: 'The registered tool has no execution dispatcher; execution is refused (fail closed).',
        riskLevel: 'high',
        details: { stage: 'tool_dispatch', action: descriptor.action },
        startedAt,
      });
      return;
    }

    const outcome = await deps.service.enforceSendEmail({
      agent,
      task_id: invocation.task_id,
      permission_id: invocation.permission_id,
      idempotency_key: idempotencyKey,
      args: invocation.args,
      input_hash: inputHash,
      transport: 'http',
      started_at: startedAt,
      trace_id: trace.trace_id,
    });

    metrics.recordDecision(String(outcome.body.reason_code ?? 'UNKNOWN'));
    const responseBody = deps.decisionSigner ? deps.decisionSigner.sign(outcome.body) : outcome.body;
    sendJson(res, outcome.status_code, responseBody);
  };
}

async function handleMcpEndpoint(
  req: IncomingMessage,
  res: ServerResponse,
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  startedAt: number,
  tools: ToolManifest,
  metrics: MetricsRegistry,
  trace: { trace_id: string },
): Promise<void> {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }

  let agent: Agent;
  let body: { value: unknown; raw: string };
  const scheme = authScheme(req.headers.authorization);

  if (await isAgentAuthRateLimited(deps, req)) {
    sendAgentRateLimited(res);
    return;
  }

  if (scheme === 'signature') {
    try {
      body = await readJsonBody(req, deps.config.maxBodyBytes);
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      sendJson(res, error.statusCode, { error: error.code, message: error.message });
      return;
    }
    const auth = await authenticateAgentRequest(req, deps, now, req.url === undefined ? '/v1/mcp' : new URL(req.url, 'http://gateway.local').pathname, body.raw);
    if (!auth.ok) {
      await sendAgentAuthFailure(req, res, deps, now, log, startedAt, 'mcp', auth, sha256Hex(body.raw));
      return;
    }
    agent = auth.agent;
  } else {
    const auth = await authenticateAgentRequest(req, deps, now, '/v1/mcp', null);
    if (!auth.ok) {
      await sendAgentAuthFailure(req, res, deps, now, log, startedAt, 'mcp', auth, sha256Hex('unauthenticated:mcp'));
      return;
    }
    agent = auth.agent;
    try {
      body = await readJsonBody(req, deps.config.maxBodyBytes);
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      sendJson(res, error.statusCode, { error: error.code, message: error.message });
      return;
    }
  }

  if (typeof body.value !== 'object' || body.value === null || Array.isArray(body.value)) {
    sendRpcError(res, null, -32600, 'Invalid Request: expected a single JSON-RPC object.');
    return;
  }
  const rpc = body.value as Record<string, unknown>;
  if (rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
    sendRpcError(res, rpcId(rpc.id), -32600, 'Invalid Request: jsonrpc must be "2.0" and method must be a string.');
    return;
  }

  const id = rpcId(rpc.id);
  const isNotification = rpc.id === undefined;

  if (isNotification) {
    // MCP clients send notifications/initialized after initialize. They expect no response.
    res.statusCode = 202;
    res.end();
    return;
  }

  if (rpc.method === 'initialize') {
    sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'ai-enforcement-gateway', version: '0.10.0' },
        instructions:
          'All send_email calls are evaluated by deterministic enforcement. A REQUIRE_APPROVAL result means a user must approve the exact action; retry only after approval. BLOCK results must not be retried as successful sends.',
      },
    });
    return;
  }

  if (rpc.method === 'ping') {
    sendJson(res, 200, { jsonrpc: '2.0', id, result: {} });
    return;
  }

  if (rpc.method === 'tools/list') {
    sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: {
        tools: tools.list().map((descriptor) => ({
          name: descriptor.name,
          description: descriptor.description,
          inputSchema: mcpInputSchema(descriptor.input_schema),
        })),
      },
    });
    return;
  }

  if (rpc.method === 'tools/call') {
    await handleMcpToolCall(
      req,
      res,
      deps,
      now,
      log,
      startedAt,
      agent,
      id,
      rpc.params,
      sha256Hex(body.raw),
      tools,
      metrics,
      trace,
    );
    return;
  }

  sendRpcError(res, id, -32601, `Method not found: ${rpc.method}`);
}

async function handleMcpToolCall(
  req: IncomingMessage,
  res: ServerResponse,
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  startedAt: number,
  agent: Agent,
  id: string | number | null,
  params: unknown,
  inputHash: string,
  tools: ToolManifest,
  metrics: MetricsRegistry,
  trace: { trace_id: string },
): Promise<void> {
  if (typeof params !== 'object' || params === null || Array.isArray(params)) {
    sendRpcError(res, id, -32602, 'Invalid params: expected an object.');
    return;
  }
  const call = params as Record<string, unknown>;
  if (typeof call.name !== 'string') {
    sendRpcError(res, id, -32602, 'Invalid params: name must be a string.');
    return;
  }
  if (!/^[a-z][a-z0-9_]{0,63}$/.test(call.name)) {
    sendRpcError(res, id, -32602, 'Invalid params: name contains unsupported characters.');
    return;
  }

  const descriptor = tools.get(call.name);
  if (descriptor === null) {
    const blocked = await sendBlockedResult(deps, now, log, {
      statusCode: 403,
      orgId: agent.org_id,
      agentId: agent.agent_id,
      taskId: 'unknown',
      toolName: call.name,
      inputHash,
      reasonCode: 'TOOL_NOT_REGISTERED',
      reasonHuman: 'This MCP tool is not registered with the gateway and cannot be executed.',
      riskLevel: 'high',
      details: { stage: 'tool_registration', transport: 'mcp', manifest_version: tools.version },
      startedAt,
    });
    sendRpcToolResult(res, id, blocked);
    return;
  }

  if (!hasScope(agent.scopes, descriptor.required_scope)) {
    const blocked = await sendBlockedResult(deps, now, log, {
      statusCode: 403,
      orgId: agent.org_id,
      agentId: agent.agent_id,
      taskId: 'unknown',
      toolName: descriptor.name,
      inputHash,
      reasonCode: 'AGENT_SCOPE_DENIED',
      reasonHuman: `The authenticated agent credential is not scoped for ${descriptor.name}.`,
      riskLevel: 'high',
      details: { stage: 'agent_scope', credential_id: agent.credential_id, transport: 'mcp' },
      startedAt,
    });
    sendRpcToolResult(res, id, blocked);
    return;
  }

  if (typeof call.arguments !== 'object' || call.arguments === null || Array.isArray(call.arguments)) {
    sendRpcError(res, id, -32602, 'Invalid params: arguments must be an object.');
    return;
  }
  const args = call.arguments as Record<string, unknown>;
  const argumentNames = schemaPropertyNames(descriptor.input_schema);
  const allowedKeys = ['task_id', 'permission_id', ...argumentNames];
  for (const key of Object.keys(args)) {
    if (!allowedKeys.includes(key)) {
      sendRpcError(res, id, -32602, `Invalid params: unknown argument "${key}".`);
      return;
    }
  }

  const envelopeArguments: Record<string, unknown> = {};
  for (const name of argumentNames) {
    if (args[name] !== undefined) envelopeArguments[name] = args[name];
  }
  const envelope: Record<string, unknown> = {
    task_id: args.task_id,
    permission_id: args.permission_id,
    arguments: envelopeArguments,
  };

  let invocation: NormalizedInvocation<SendEmailArgs>;
  let idempotencyKey: string;
  try {
    invocation = descriptor.validate(envelope) as NormalizedInvocation<SendEmailArgs>;
    idempotencyKey = validateIdempotencyKey(headerValue(req.headers['idempotency-key']));
  } catch (error) {
    if (!(error instanceof ValidationError)) throw error;
    const blocked = await sendBlockedResult(deps, now, log, {
      statusCode: 400,
      orgId: agent.org_id,
      agentId: agent.agent_id,
      taskId: extractTaskId(envelope),
      toolName: descriptor.name,
      inputHash,
      reasonCode: 'INPUT_INVALID',
      reasonHuman: `Request rejected by input validation: ${error.message}`,
      riskLevel: 'low',
      details: { stage: 'input_validation', validation_code: error.code, transport: 'mcp' },
      startedAt,
    });
    sendRpcToolResult(res, id, blocked);
    return;
  }

  if (descriptor.action !== 'send_email') {
    const blocked = await sendBlockedResult(deps, now, log, {
      statusCode: 503,
      orgId: agent.org_id,
      agentId: agent.agent_id,
      taskId: invocation.task_id,
      toolName: descriptor.name,
      inputHash,
      reasonCode: 'TOOL_DISPATCH_UNAVAILABLE',
      reasonHuman: 'The registered tool has no execution dispatcher; execution is refused (fail closed).',
      riskLevel: 'high',
      details: { stage: 'tool_dispatch', action: descriptor.action, transport: 'mcp' },
      startedAt,
    });
    sendRpcToolResult(res, id, blocked);
    return;
  }

  const outcome = await deps.service.enforceSendEmail({
    agent,
    task_id: invocation.task_id,
    permission_id: invocation.permission_id,
    idempotency_key: idempotencyKey,
    args: invocation.args,
    input_hash: inputHash,
    transport: 'mcp',
    started_at: startedAt,
    trace_id: trace.trace_id,
  });
  metrics.recordDecision(String(outcome.body.reason_code ?? 'UNKNOWN'));
  const mcpBody = deps.decisionSigner ? deps.decisionSigner.sign(outcome.body) : outcome.body;
  sendRpcToolResult(res, id, mcpBody);
}

/** MCP tool schemas inline the task/permission envelope around the tool arguments. */
function mcpInputSchema(schema: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const required = Array.isArray(schema.required)
    ? schema.required.filter((value): value is string => typeof value === 'string')
    : [];
  return {
    type: 'object',
    additionalProperties: false,
    required: ['task_id', 'permission_id', ...required],
    properties: {
      task_id: { type: 'string' },
      permission_id: { type: 'string' },
      ...schemaProperties(schema),
    },
  };
}

function schemaPropertyNames(schema: Readonly<Record<string, unknown>>): string[] {
  return Object.keys(schemaProperties(schema));
}

function schemaProperties(schema: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const properties = schema.properties;
  if (typeof properties !== 'object' || properties === null || Array.isArray(properties)) return {};
  return properties as Record<string, unknown>;
}

function sendRpcToolResult(res: ServerResponse, id: string | number | null, body: Record<string, unknown>): void {
  sendJson(res, 200, {
    jsonrpc: '2.0',
    id,
    result: {
      content: [{ type: 'text', text: JSON.stringify(body) }],
      structuredContent: body,
      isError: body.decision !== 'ALLOW' || body.executed !== true,
    },
  });
}

function sendRpcError(
  res: ServerResponse,
  id: string | number | null,
  code: number,
  message: string,
): void {
  sendJson(res, 200, { jsonrpc: '2.0', id, error: { code, message } });
}

function rpcId(value: unknown): string | number | null {
  if (typeof value === 'string' || typeof value === 'number') return value;
  return null;
}

type AgentAuthOutcome =
  | { ok: true; agent: Agent }
  | { ok: false; code: string; message: string; agent: Agent | null };

type AuthScheme = 'bearer' | 'signature' | 'none';

function authScheme(header: string | string[] | undefined): AuthScheme {
  if (typeof header !== 'string') return 'none';
  if (/^Bearer [^\s]+$/.test(header.trim())) return 'bearer';
  if (/^AEG-Signature [0-9a-f-]{36}$/i.test(header.trim())) return 'signature';
  return 'none';
}

async function authenticateAgentRequest(
  req: IncomingMessage,
  deps: GatewayDeps,
  now: () => Date,
  path: string,
  bodyRaw: string | null,
): Promise<AgentAuthOutcome> {
  const header = req.headers.authorization;
  const scheme = authScheme(header);

  if (scheme === 'bearer') {
    if (deps.config.requireSignedAgentAuth) {
      return {
        ok: false,
        code: 'SIGNED_AUTH_REQUIRED',
        message: 'This gateway requires proof-of-possession request signing.',
        agent: null,
      };
    }
    const token = extractBearer(header);
    if (token === null) {
      return { ok: false, code: 'UNAUTHENTICATED', message: 'Missing agent credential.', agent: null };
    }
    const result: AgentAuthResult = await deps.agents.authenticateBearer(
      token,
      clientIp(req, deps.config) ?? undefined,
      now(),
    );
    return result.ok
      ? { ok: true, agent: result.agent }
      : { ok: false, code: result.code, message: result.message, agent: result.agent };
  }

  if (scheme === 'signature') {
    if (bodyRaw === null) {
      return {
        ok: false,
        code: 'REQUEST_SIGNATURE_INVALID',
        message: 'A signed request must include a JSON body.',
        agent: null,
      };
    }
    const parsed = parseSignatureAuthorization(header);
    if (!parsed) {
      return { ok: false, code: 'REQUEST_SIGNATURE_INVALID', message: 'Malformed signature credential.', agent: null };
    }

    const algorithm = headerValue(req.headers['x-aeg-algorithm']);
    if (algorithm !== undefined && algorithm.toLowerCase() !== 'ed25519') {
      // Explicitly reject algorithm confusion instead of silently guessing.
      return {
        ok: false,
        code: 'REQUEST_SIGNATURE_INVALID',
        message: 'Only Ed25519 request signatures are accepted.',
        agent: null,
      };
    }

    const credential = await deps.agents.getSigningCredential(
      parsed.credentialId,
      clientIp(req, deps.config) ?? undefined,
      now(),
    );
    if (!('publicKey' in credential)) {
      if (credential.ok) {
        return {
          ok: false,
          code: 'SIGNED_AUTH_NOT_CONFIGURED',
          message: 'This credential has no request-signing public key configured.',
          agent: credential.agent,
        };
      }
      return { ok: false, code: credential.code, message: credential.message, agent: credential.agent };
    }

    const verified = verifyRequestSignature({
      publicKey: credential.publicKey,
      method: req.method ?? 'POST',
      path,
      timestamp: headerValue(req.headers['x-aeg-timestamp']),
      nonce: headerValue(req.headers['x-aeg-nonce']),
      signature: headerValue(req.headers['x-aeg-signature']),
      bodyHash: sha256Hex(bodyRaw),
      now: now(),
    });
    if (!verified.ok) {
      return { ok: false, code: verified.code, message: verified.message, agent: credential.agent };
    }

    const nonce = headerValue(req.headers['x-aeg-nonce']);
    if (!nonce || !(await deps.nonces.consume(credential.agent.credential_id, nonce, now()))) {
      return {
        ok: false,
        code: 'REPLAY_DETECTED',
        message: 'This request nonce was already used.',
        agent: credential.agent,
      };
    }
    return { ok: true, agent: { ...credential.agent, auth_method: 'signed' } };
  }

  return { ok: false, code: 'UNAUTHENTICATED', message: 'Missing or malformed agent credential.', agent: null };
}

function agentAuthFailureKey(req: IncomingMessage, config: GatewayConfig): string {
  return `agent-auth-fail:${clientIp(req, config) ?? 'unknown'}`;
}

async function isAgentAuthRateLimited(deps: GatewayDeps, req: IncomingMessage): Promise<boolean> {
  try {
    return await deps.rateLimiter.isLimited(
      agentAuthFailureKey(req, deps.config),
      deps.config.agentAuthFailureLimitPerMinute,
    );
  } catch {
    // A limiter outage must not open an unauthenticated request flood, but the
    // authentication path still runs and remains fail-closed. Treat as limited.
    return true;
  }
}

function sendAgentRateLimited(res: ServerResponse): void {
  res.setHeader('Connection', 'close');
  res.setHeader('Retry-After', '60');
  sendJson(res, 429, {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: 'AUTH_RATE_LIMITED',
    reason_human: 'Too many failed authentication attempts from this source. Retry later.',
    event_id: null,
  });
}

async function sendAgentAuthFailure(
  req: IncomingMessage,
  res: ServerResponse,
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  startedAt: number,
  toolName: string,
  auth: Extract<AgentAuthOutcome, { ok: false }>,
  inputHash: string,
): Promise<void> {
  await deps.rateLimiter.record(agentAuthFailureKey(req, deps.config), 60_000).catch(() => undefined);
  res.setHeader('Connection', 'close');
  const event = await tryRecord(deps, now, log, {
    statusCode: 401,
    orgId: auth.agent?.org_id ?? 'unknown',
    agentId: auth.agent?.agent_id ?? 'unauthenticated',
    taskId: 'unknown',
    toolName,
    inputHash,
    reasonCode: auth.code,
    reasonHuman: 'Authentication failed. The action was not evaluated or executed.',
    riskLevel: 'high',
    details: {
      stage: 'authentication',
      body_read: auth.code !== 'UNAUTHENTICATED' && auth.code !== 'SIGNED_AUTH_REQUIRED',
      credential_id: auth.agent?.credential_id ?? null,
    },
    startedAt,
  });

  sendJson(res, event ? 401 : 503, {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: event ? auth.code : 'AUDIT_UNAVAILABLE',
    reason_human: event
      ? 'Authentication failed. The action was not evaluated or executed.'
      : 'Audit storage is unavailable; execution is refused (fail closed).',
    event_id: event?.event_id ?? null,
  });
}

async function sendTransportBlock(
  res: ServerResponse,
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  startedAt: number,
  toolName: string,
  error: HttpError,
  agent: Agent | null,
): Promise<void> {
  res.setHeader('Connection', 'close');
  await sendBlocked(res, deps, now, log, {
    statusCode: error.statusCode,
    orgId: agent?.org_id ?? 'unknown',
    agentId: agent?.agent_id ?? 'unauthenticated',
    taskId: 'unknown',
    toolName,
    inputHash: sha256Hex(error.rawBody ?? `unread:${error.code}`),
    reasonCode: error.code,
    reasonHuman: error.message,
    riskLevel: 'low',
    details: { stage: 'input_transport', bytes_hashed: error.rawBody !== null },
    startedAt,
  });
}

interface BlockParams {
  statusCode: number;
  orgId: string;
  agentId: string;
  taskId: string;
  toolName: string;
  inputHash: string;
  reasonCode: string;
  reasonHuman: string;
  riskLevel: RiskLevel;
  details: Record<string, unknown>;
  startedAt: number;
}

async function sendBlocked(
  res: ServerResponse,
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  params: BlockParams,
): Promise<void> {
  const event = await tryRecord(deps, now, log, params);
  if (!event) {
    sendJson(res, 503, {
      decision: 'BLOCK',
      authorized: false,
      executed: false,
      execution_status: 'NOT_EXECUTED',
      reason_code: 'AUDIT_UNAVAILABLE',
      reason_human: 'Audit storage is unavailable; execution is refused (fail closed).',
      event_id: null,
    });
    return;
  }
  sendJson(res, params.statusCode, {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: params.reasonCode,
    reason_human: params.reasonHuman,
    event_id: event.event_id,
  });
}

async function sendBlockedResult(
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  params: BlockParams,
): Promise<Record<string, unknown>> {
  const event = await tryRecord(deps, now, log, params);
  if (!event) {
    return {
      decision: 'BLOCK',
      authorized: false,
      executed: false,
      execution_status: 'NOT_EXECUTED',
      reason_code: 'AUDIT_UNAVAILABLE',
      reason_human: 'Audit storage is unavailable; execution is refused (fail closed).',
      event_id: null,
    };
  }
  return {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: params.reasonCode,
    reason_human: params.reasonHuman,
    event_id: event.event_id,
  };
}

async function tryRecord(
  deps: GatewayDeps,
  now: () => Date,
  log: NonNullable<GatewayDeps['log']>,
  params: BlockParams,
): Promise<AuditEvent | null> {
  try {
    return await appendDecisionAudit(deps.audit, now, {
      org_id: params.orgId,
      agent_id: params.agentId,
      task_id: params.taskId,
      tool_name: params.toolName,
      input_hash: params.inputHash,
      decision: 'BLOCK',
      reason_code: params.reasonCode,
      reason_human: params.reasonHuman,
      risk_level: params.riskLevel,
      latency_ms: performance.now() - params.startedAt,
      policy_latency_ms: 0,
      execution_status: 'NOT_EXECUTED',
      details: params.details,
    });
  } catch (error) {
    log('error', 'audit append failed', { error: String(error), reason_code: params.reasonCode });
    return null;
  }
}

function extractTaskId(value: unknown): string {
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    const taskId = (value as Record<string, unknown>).task_id;
    if (typeof taskId === 'string' && TASK_ID_RE.test(taskId)) return taskId;
  }
  return 'unknown';
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

function defaultLog(
  level: 'info' | 'warn' | 'error',
  message: string,
  fields?: Record<string, unknown>,
): void {
  const line = JSON.stringify({ level, message, ...fields });
  if (level === 'error') console.error(line);
  else console.log(line);
}
