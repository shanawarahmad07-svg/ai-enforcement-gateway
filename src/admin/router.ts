import type { IncomingMessage, ServerResponse } from 'node:http';
import type { GatewayConfig } from '../config.ts';
import type { AuditStore } from '../audit/store.ts';
import type { AdminAuditStore } from '../audit/adminStore.ts';
import type { PermissionRecord, SignedPermission } from '../permissions/types.ts';
import type { PermissionStore } from '../permissions/store.ts';
import type { OperationStatus, OperationStore } from '../idempotency/operations.ts';
import type { IntegrationCoverage } from '../coverage/registry.ts';
import type { IssuerKeyStore } from '../permissions/keyring.ts';
import type { AgentStore } from '../identity/agentStore.ts';
import type { AdminPrincipal, AdminStore } from '../identity/adminStore.ts';
import type { RateLimiter } from '../security/rateLimit.ts';
import type { Database } from '../db/database.ts';
import type { ReconciliationService } from '../reconciliation/service.ts';
import type { SupervisionStore } from '../supervision/store.ts';
import type { SupervisedTaskStatus } from '../supervision/types.ts';
import { activePolicyInfo } from '../policy/cedar.ts';
import type { ApprovalStore } from '../approvals/store.ts';
import type { ApprovalStatus } from '../approvals/types.ts';
import { buildCoverageReport } from '../coverage/registry.ts';
import { verifySignedPermissionWithResolver } from '../permissions/crypto.ts';
import { extractBearer } from '../auth/agentAuth.ts';
import { adminHasScope } from '../identity/adminStore.ts';
import { tokenPrefixHint } from '../identity/tokens.ts';
import { exportAuditBatch } from '../audit/export.ts';
import { HttpError, readJsonBody, sendJson } from '../util/http.ts';
import { clientIp } from '../security/requestTransport.ts';
import type { MetricsRegistry } from '../observability/telemetry.ts';
import { renderPrometheus } from '../observability/telemetry.ts';

export interface AdminDeps {
  config: GatewayConfig;
  audit: AuditStore;
  adminAudit: AdminAuditStore;
  permissions: PermissionStore;
  operations: OperationStore;
  integrations: IntegrationCoverage[];
  issuerKeys: IssuerKeyStore;
  agents: AgentStore;
  admins: AdminStore;
  rateLimiter: RateLimiter;
  reconciliation: ReconciliationService;
  supervision?: SupervisionStore;
  approvals?: ApprovalStore;
  metrics?: MetricsRegistry;
  db: Database;
  now?: () => Date;
  log?: (level: 'info' | 'warn' | 'error', message: string, fields?: Record<string, unknown>) => void;
}

const PERMISSION_PATH_RE = /^\/v1\/admin\/permissions\/([0-9a-f-]{36})\/revoke$/;
const OPERATION_PATH_RE = /^\/v1\/admin\/operations\/([0-9a-f-]{36})\/mark-unknown$/;
const OPERATION_RECONCILE_RE = /^\/v1\/admin\/operations\/([0-9a-f-]{36})\/reconcile$/;
const ISSUER_KEY_PATH_RE = /^\/v1\/admin\/issuer-keys\/([A-Za-z0-9._:-]{1,128})\/(retire|revoke)$/;
const AGENT_DISABLE_RE = /^\/v1\/admin\/agents\/([A-Za-z0-9._:-]{1,128})\/disable$/;
const AGENT_CREDENTIALS_RE = /^\/v1\/admin\/agents\/([A-Za-z0-9._:-]{1,128})\/credentials$/;
const AGENT_CREDENTIAL_REVOKE_RE =
  /^\/v1\/admin\/agents\/([A-Za-z0-9._:-]{1,128})\/credentials\/([0-9a-f-]{36})\/revoke$/;
const ADMIN_CREDENTIAL_REVOKE_RE = /^\/v1\/admin\/admin-credentials\/([0-9a-f-]{36})\/revoke$/;
const SUPERVISED_TASK_PATH_RE =
  /^\/v1\/admin\/supervised-tasks\/([A-Za-z0-9._:-]{1,128})\/(activity|complete)$/;
const APPROVAL_DECIDE_RE = /^\/v1\/admin\/approvals\/([0-9a-f-]{36})\/(approve|reject)$/;
const ORG_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export async function handleAdmin(
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  deps: AdminDeps,
): Promise<void> {
  const now = deps.now?.() ?? new Date();
  const log = deps.log ?? (() => undefined);
  const token = extractBearer(req.headers.authorization);
  const ip = clientIp(req, deps.config) ?? 'unknown';

  // Admin surface is disabled only when there is no bootstrap token and no
  // credential was ever provisioned. Existing credentials remain usable after
  // the bootstrap token is removed.
  if (deps.config.adminBootstrapToken === null && (await deps.admins.count()) === 0) {
    sendJson(res, 404, { error: 'NOT_FOUND' });
    return;
  }

  const failureKey = `admin-auth-fail:${ip}:${token === null ? 'none' : tokenPrefixHint(token)}`;
  if (await deps.rateLimiter.isLimited(failureKey, deps.config.adminAuthFailureLimitPerMinute)) {
    log('warn', 'admin_rate_limited', { ip, stage: 'authentication' });
    res.setHeader('Retry-After', '60');
    sendJson(res, 429, { error: 'RATE_LIMITED' });
    return;
  }

  const auth = token === null
    ? { ok: false as const, code: 'ADMIN_CREDENTIAL_INVALID' as const, message: 'Missing administrator credential.' }
    : await deps.admins.authenticate(token, now);
  if (!auth.ok) {
    await deps.rateLimiter.record(failureKey, 60_000);
    log('warn', 'admin_auth_failed', {
      ip,
      credential_hint: token === null ? 'none' : tokenPrefixHint(token),
      reason: auth.code,
    });
    sendJson(res, 401, { error: 'UNAUTHORIZED', reason_code: auth.code });
    return;
  }

  const principal = auth.principal;
  const requestLimit = await deps.rateLimiter.consume(
    `admin-request:${principal.credential_id}`,
    deps.config.adminRateLimitPerMinute,
    60_000,
  );
  if (!requestLimit.allowed) {
    log('warn', 'admin_rate_limited', { ip, admin_id: principal.admin_id, stage: 'request' });
    res.setHeader('Retry-After', String(requestLimit.retryAfterSeconds));
    sendJson(res, 429, { error: 'RATE_LIMITED' });
    return;
  }

  const path = url.pathname;

  if (path === '/v1/admin/audit/events' && req.method === 'GET') {
    if (!requireScope(res, principal, 'audit:read')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const events = await deps.audit.list(org.orgId, limitParam(url));
    sendJson(res, 200, { org_id: org.orgId, count: events.length, events });
    return;
  }

  if (path === '/v1/admin/audit/verify' && req.method === 'GET') {
    if (!requireScope(res, principal, 'audit:read')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const report = await deps.audit.verify(org.orgId);
    sendJson(res, report.ok ? 200 : 409, report);
    return;
  }

  if (path === '/v1/admin/audit/export' && req.method === 'POST') {
    if (!requireScope(res, principal, 'audit:export')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    if (deps.config.auditExportUrl === null || deps.config.auditExportSecret === null) {
      sendJson(res, 503, { error: 'AUDIT_EXPORT_NOT_CONFIGURED' });
      return;
    }
    try {
      const result = await exportAuditBatch(deps.db, {
        orgId: org.orgId,
        url: deps.config.auditExportUrl,
        secret: deps.config.auditExportSecret,
      });
      sendJson(res, 200, { org_id: org.orgId, ...result });
    } catch (error) {
      log('error', 'audit export failed', { error: String(error) });
      sendJson(res, 502, { error: 'AUDIT_EXPORT_FAILED' });
    }
    return;
  }

  if (path === '/v1/admin/admin-audit' && req.method === 'GET') {
    if (!requireScope(res, principal, 'admin_audit:read')) return;
    const chain = resolveAdminChain(url, principal);
    if (!chain.ok) return sendOrgError(res, chain.code);
    const events = await deps.adminAudit.list(chain.chainId, limitParam(url));
    sendJson(res, 200, { chain_id: chain.chainId, count: events.length, events });
    return;
  }

  if (path === '/v1/admin/admin-audit/verify' && req.method === 'GET') {
    if (!requireScope(res, principal, 'admin_audit:read')) return;
    const chain = resolveAdminChain(url, principal);
    if (!chain.ok) return sendOrgError(res, chain.code);
    const report = await deps.adminAudit.verify(chain.chainId);
    sendJson(res, report.ok ? 200 : 409, report);
    return;
  }

  if (path === '/v1/admin/coverage' && req.method === 'GET') {
    if (!requireScope(res, principal, 'coverage:read')) return;
    sendJson(res, 200, buildCoverageReport(deps.integrations));
    return;
  }

  if (path === '/v1/admin/policy' && req.method === 'GET') {
    if (!requireScope(res, principal, 'policy:read')) return;
    sendJson(res, 200, activePolicyInfo());
    return;
  }

  if (path === '/v1/admin/metrics' && req.method === 'GET') {
    if (!requireScope(res, principal, 'metrics:read')) return;
    if (!deps.metrics) return sendJson(res, 503, { error: 'METRICS_NOT_CONFIGURED' });
    sendJson(res, 200, deps.metrics.snapshot());
    return;
  }

  if (path === '/v1/admin/metrics/prometheus' && req.method === 'GET') {
    if (!requireScope(res, principal, 'metrics:read')) return;
    if (!deps.metrics) return sendJson(res, 503, { error: 'METRICS_NOT_CONFIGURED' });
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(renderPrometheus(deps.metrics.snapshot()));
    return;
  }

  if (path === '/v1/admin/supervised-tasks' && req.method === 'GET') {
    if (!requireScope(res, principal, 'supervision:read')) return;
    if (!deps.supervision) return sendJson(res, 503, { error: 'SUPERVISION_NOT_CONFIGURED' });
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const statusParam = url.searchParams.get('status');
    if (statusParam && !['active', 'completed', 'cancelled'].includes(statusParam)) {
      return sendJson(res, 400, { error: 'INVALID_STATUS' });
    }
    const tasks = await deps.supervision.listTasks(
      org.orgId,
      (statusParam as SupervisedTaskStatus | null) ?? null,
      limitParam(url),
    );
    sendJson(res, 200, { org_id: org.orgId, count: tasks.length, tasks });
    return;
  }

  if (path === '/v1/admin/supervised-tasks' && req.method === 'POST') {
    if (!requireScope(res, principal, 'supervision:write')) return;
    if (!deps.supervision) return sendJson(res, 503, { error: 'SUPERVISION_NOT_CONFIGURED' });
    const body = await readObject(req, res, deps);
    if (!body) return;
    try {
      const orgId = requireString(body.org_id, 'org_id');
      if (!principalAllowsOrg(principal, orgId)) return sendOrgForbidden(res);
      const agentId = requireString(body.agent_id, 'agent_id');
      const agent = await deps.agents.getAgent(agentId);
      if (!agent) return sendJson(res, 400, { error: 'AGENT_NOT_FOUND' });
      if (agent.org_id !== orgId) return sendJson(res, 400, { error: 'AGENT_ORG_MISMATCH' });
      const taskId = requireString(body.task_id, 'task_id');
      if (!(await auditAttempt(deps, principal, 'task.supervise', taskId, orgId))) return;
      const task = await deps.supervision.upsertTask({
        org_id: orgId,
        task_id: taskId,
        agent_id: agentId,
        objective: requireString(body.objective, 'objective'),
        max_tool_calls: optionalNumber(body.max_tool_calls, 'max_tool_calls'),
        max_duration_seconds: optionalNumber(body.max_duration_seconds, 'max_duration_seconds'),
        approval_actions: optionalStringArray(body.approval_actions, 'approval_actions'),
        repetition_threshold: optionalNumber(body.repetition_threshold, 'repetition_threshold') ?? undefined,
      });
      await auditOutcome(deps, principal, 'task.supervise', task.task_id, 'SUCCESS', orgId, {
        agent_id: task.agent_id,
        approval_actions: task.approval_actions,
      });
      sendJson(res, 201, task);
    } catch (error) {
      const message = (error as Error).message;
      await auditOutcome(deps, principal, 'task.supervise', optionalString(body.task_id, 'task_id'), 'FAILED', null, {
        error: message,
      });
      sendJson(res, 400, { error: message });
    }
    return;
  }

  const supervisedTaskMatch = SUPERVISED_TASK_PATH_RE.exec(path);
  if (supervisedTaskMatch?.[1] && supervisedTaskMatch[2] === 'activity' && req.method === 'GET') {
    if (!requireScope(res, principal, 'supervision:read')) return;
    if (!deps.supervision) return sendJson(res, 503, { error: 'SUPERVISION_NOT_CONFIGURED' });
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const activity = await deps.supervision.listActivity(org.orgId, supervisedTaskMatch[1], limitParam(url));
    if (activity.task === null) return sendJson(res, 404, { error: 'TASK_NOT_FOUND' });
    sendJson(res, 200, {
      org_id: org.orgId,
      task: activity.task,
      count: activity.operations.length,
      operations: activity.operations,
    });
    return;
  }

  if (supervisedTaskMatch?.[1] && supervisedTaskMatch[2] === 'complete' && req.method === 'POST') {
    if (!requireScope(res, principal, 'supervision:write')) return;
    if (!deps.supervision) return sendJson(res, 503, { error: 'SUPERVISION_NOT_CONFIGURED' });
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const body = await readOptionalObject(req, res, deps);
    if (body === null) return;
    if (body.status !== undefined && body.status !== 'completed' && body.status !== 'cancelled') {
      return sendJson(res, 400, { error: 'INVALID_STATUS' });
    }
    const status = body.status === 'cancelled' ? 'cancelled' : 'completed';
    if (!(await auditAttempt(deps, principal, 'task.complete', supervisedTaskMatch[1], org.orgId))) return;
    const task = await deps.supervision.setStatus(org.orgId, supervisedTaskMatch[1], status);
    await auditOutcome(
      deps,
      principal,
      'task.complete',
      supervisedTaskMatch[1],
      task ? 'SUCCESS' : 'NOT_FOUND_OR_INACTIVE',
      org.orgId,
      { status },
    );
    sendJson(res, task ? 200 : 404, { task_id: supervisedTaskMatch[1], status: task?.status ?? null });
    return;
  }

  if (path === '/v1/admin/approvals' && req.method === 'GET') {
    if (!requireScope(res, principal, 'approvals:read')) return;
    if (!deps.approvals) return sendJson(res, 503, { error: 'APPROVALS_NOT_CONFIGURED' });
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const statusParam = url.searchParams.get('status');
    if (
      statusParam &&
      !['pending', 'approved', 'rejected', 'expired', 'consumed'].includes(statusParam)
    ) {
      return sendJson(res, 400, { error: 'INVALID_STATUS' });
    }
    const approvals = await deps.approvals.list(
      org.orgId,
      (statusParam as ApprovalStatus | null) ?? null,
      limitParam(url),
      now,
    );
    sendJson(res, 200, { org_id: org.orgId, count: approvals.length, approvals });
    return;
  }

  const approvalMatch = APPROVAL_DECIDE_RE.exec(path);
  if (approvalMatch?.[1] && approvalMatch[2] && req.method === 'POST') {
    if (!requireScope(res, principal, 'approvals:write')) return;
    if (!deps.approvals) return sendJson(res, 503, { error: 'APPROVALS_NOT_CONFIGURED' });
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const body = await readOptionalObject(req, res, deps);
    if (body === null) return;
    const existing = await deps.approvals.get(org.orgId, approvalMatch[1], now);
    if (!existing) return sendJson(res, 404, { error: 'APPROVAL_NOT_FOUND' });
    if (!principalAllowsOrg(principal, existing.org_id)) return sendOrgForbidden(res);
    const decision = approvalMatch[2] === 'approve' ? 'approved' : 'rejected';
    if (!(await auditAttempt(deps, principal, `approval.${approvalMatch[2]}`, existing.approval_id, org.orgId))) {
      return;
    }
    const updated = await deps.approvals.decide(
      org.orgId,
      existing.approval_id,
      decision,
      principal.admin_id,
      now,
    );
    await auditOutcome(
      deps,
      principal,
      `approval.${approvalMatch[2]}`,
      existing.approval_id,
      updated ? 'SUCCESS' : 'STALE',
      org.orgId,
      {
        previous_status: existing.status,
        reason: optionalString(body.reason, 'reason'),
      },
    );
    if (!updated) {
      const current = await deps.approvals.get(org.orgId, existing.approval_id, now);
      return sendJson(res, 409, {
        error: 'APPROVAL_NOT_PENDING',
        status: current?.status ?? existing.status,
      });
    }
    sendJson(res, 200, updated);
    return;
  }

  if (path === '/v1/admin/permissions' && req.method === 'POST') {
    if (!requireScope(res, principal, 'permissions:write')) return;
    await registerPermission(req, res, deps, principal, now);
    return;
  }

  if (path === '/v1/admin/permissions' && req.method === 'GET') {
    if (!requireScope(res, principal, 'permissions:read')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const records = await deps.permissions.list(org.orgId, limitParam(url));
    sendJson(res, 200, { org_id: org.orgId, count: records.length, permissions: records.map(publicPermission) });
    return;
  }

  const revokeMatch = PERMISSION_PATH_RE.exec(path);
  if (revokeMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'permissions:write')) return;
    const record = await deps.permissions.get(revokeMatch[1]);
    if (!record) return sendJson(res, 404, { permission_id: revokeMatch[1], revoked: false });
    if (!principalAllowsOrg(principal, record.org_id)) return sendOrgForbidden(res);
    if (!(await auditAttempt(deps, principal, 'permission.revoke', record.permission_id, record.org_id))) return;
    const revoked = await deps.permissions.revoke(record.permission_id, record.org_id);
    await auditOutcome(deps, principal, 'permission.revoke', record.permission_id, revoked ? 'SUCCESS' : 'NOOP', record.org_id, {
      revoked,
    });
    sendJson(res, revoked ? 200 : 404, { permission_id: record.permission_id, revoked });
    return;
  }

  if (path === '/v1/admin/operations' && req.method === 'GET') {
    if (!requireScope(res, principal, 'operations:read')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    const statusParam = url.searchParams.get('status');
    if (statusParam && !['PENDING', 'EXECUTED', 'FAILED', 'UNKNOWN'].includes(statusParam)) {
      sendJson(res, 400, { error: 'INVALID_STATUS' });
      return;
    }
    const operations = await deps.operations.list(
      org.orgId,
      (statusParam as OperationStatus | null) ?? null,
      limitParam(url),
    );
    sendJson(res, 200, { org_id: org.orgId, count: operations.length, operations });
    return;
  }

  const unknownMatch = OPERATION_PATH_RE.exec(path);
  if (unknownMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'operations:write')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    if (!(await auditAttempt(deps, principal, 'operation.mark_unknown', unknownMatch[1], org.orgId))) return;
    const operation = await deps.operations.markUnknown(unknownMatch[1], org.orgId);
    await auditOutcome(deps, principal, 'operation.mark_unknown', unknownMatch[1], operation ? 'SUCCESS' : 'NOT_FOUND', org.orgId, {
      operation_id: unknownMatch[1],
    });
    sendJson(res, operation ? 200 : 404, { operation_id: unknownMatch[1], operation });
    return;
  }

  const reconcileMatch = OPERATION_RECONCILE_RE.exec(path);
  if (reconcileMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'operations:write')) return;
    const org = resolveOrg(url, principal);
    if (!org.ok) return sendOrgError(res, org.code);
    if (!(await auditAttempt(deps, principal, 'operation.reconcile', reconcileMatch[1], org.orgId))) return;
    const result = await deps.reconciliation.reconcile(reconcileMatch[1], org.orgId);
    await auditOutcome(
      deps,
      principal,
      'operation.reconcile',
      reconcileMatch[1],
      result.status_code < 400 ? 'SUCCESS' : 'FAILED',
      org.orgId,
      { status_code: result.status_code },
    );
    sendJson(res, result.status_code, result.body);
    return;
  }

  if (path === '/v1/admin/issuer-keys' && req.method === 'GET') {
    if (!requireScope(res, principal, 'issuer_keys:read')) return;
    if (!requireGlobal(res, principal)) return;
    const keys = await deps.issuerKeys.list();
    sendJson(res, 200, { count: keys.length, keys: keys.map(publicIssuerKey) });
    return;
  }

  if (path === '/v1/admin/issuer-keys' && req.method === 'POST') {
    if (!requireScope(res, principal, 'issuer_keys:write')) return;
    if (!requireGlobal(res, principal)) return;
    const body = await readObject(req, res, deps);
    if (!body) return;
    if (!(await auditAttempt(deps, principal, 'issuer_key.register', optionalString(body.key_id, 'key_id'), null))) return;
    try {
      const result = await deps.issuerKeys.register({
        key_id: requireString(body.key_id, 'key_id'),
        public_key: requireString(body.public_key, 'public_key'),
        not_before: optionalString(body.not_before, 'not_before'),
        not_after: optionalString(body.not_after, 'not_after'),
      });
      await auditOutcome(deps, principal, 'issuer_key.register', result.record.key_id, 'SUCCESS', null, {
        created: result.created,
        status: result.record.status,
      });
      sendJson(res, result.created ? 201 : 200, {
        key_id: result.record.key_id,
        created: result.created,
        key: publicIssuerKey(result.record),
      });
    } catch (error) {
      const message = (error as Error).message;
      await auditOutcome(deps, principal, 'issuer_key.register', optionalString(body.key_id, 'key_id'), 'FAILED', null, {
        error: message,
      });
      if (message === 'ISSUER_KEY_CONFLICT') {
        sendJson(res, 409, { error: 'ISSUER_KEY_CONFLICT', message: 'This key_id already exists with different key material.' });
        return;
      }
      sendJson(res, 400, { error: 'INVALID_ISSUER_KEY', message });
    }
    return;
  }

  const issuerKeyMatch = ISSUER_KEY_PATH_RE.exec(path);
  if (issuerKeyMatch?.[1] && issuerKeyMatch[2] && req.method === 'POST') {
    if (!requireScope(res, principal, 'issuer_keys:write')) return;
    if (!requireGlobal(res, principal)) return;
    const action = issuerKeyMatch[2] === 'revoke' ? 'issuer_key.revoke' : 'issuer_key.retire';
    if (!(await auditAttempt(deps, principal, action, issuerKeyMatch[1], null))) return;
    if (issuerKeyMatch[2] === 'revoke') {
      const revoked = await deps.issuerKeys.revoke(issuerKeyMatch[1]);
      await auditOutcome(deps, principal, action, issuerKeyMatch[1], revoked ? 'SUCCESS' : 'NOT_FOUND', null, { revoked });
      sendJson(res, revoked ? 200 : 404, { key_id: issuerKeyMatch[1], revoked });
      return;
    }
    const body = await readOptionalObject(req, res, deps);
    if (body === null) return;
    try {
      const record = await deps.issuerKeys.retire(issuerKeyMatch[1], optionalString(body.not_after, 'not_after'));
      await auditOutcome(deps, principal, action, issuerKeyMatch[1], record ? 'SUCCESS' : 'NOT_FOUND', null, {
        retired: record !== null,
      });
      sendJson(res, record ? 200 : 404, record ? { key_id: record.key_id, key: publicIssuerKey(record) } : { key_id: issuerKeyMatch[1], retired: false });
    } catch (error) {
      await auditOutcome(deps, principal, action, issuerKeyMatch[1], 'FAILED', null, { error: (error as Error).message });
      sendJson(res, 400, { error: 'INVALID_ISSUER_KEY', message: (error as Error).message });
    }
    return;
  }

  if (path === '/v1/admin/agents' && req.method === 'GET') {
    if (!requireScope(res, principal, 'agents:read')) return;
    const requested = optionalOrg(url);
    if (requested === undefined) return sendOrgError(res, 'INVALID_ORG_ID');
    if (principal.org_id !== null && requested !== null && requested !== principal.org_id) return sendOrgForbidden(res);
    const orgId = principal.org_id ?? requested;
    const agents = await deps.agents.listAgents(orgId, limitParam(url));
    sendJson(res, 200, { count: agents.length, agents });
    return;
  }

  if (path === '/v1/admin/agents' && req.method === 'POST') {
    if (!requireScope(res, principal, 'agents:write')) return;
    const body = await readObject(req, res, deps);
    if (!body) return;
    const orgId = requireString(body.org_id, 'org_id');
    if (!principalAllowsOrg(principal, orgId)) return sendOrgForbidden(res);
    if (!(await auditAttempt(deps, principal, 'agent.create', requireString(body.agent_id, 'agent_id'), orgId))) return;
    try {
      const agent = await deps.agents.createAgent({
        agent_id: requireString(body.agent_id, 'agent_id'),
        org_id: orgId,
        name: optionalString(body.name, 'name') ?? undefined,
        allowed_ips: optionalStringArray(body.allowed_ips, 'allowed_ips'),
      });
      await auditOutcome(deps, principal, 'agent.create', agent.agent_id, 'SUCCESS', orgId, {});
      sendJson(res, 201, agent);
    } catch (error) {
      const message = (error as Error).message;
      await auditOutcome(deps, principal, 'agent.create', String(body.agent_id), 'FAILED', orgId, { error: message });
      sendJson(res, message === 'AGENT_ALREADY_EXISTS' ? 409 : 400, { error: message });
    }
    return;
  }

  const disableMatch = AGENT_DISABLE_RE.exec(path);
  if (disableMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'agents:write')) return;
    const agent = await deps.agents.getAgent(disableMatch[1]);
    if (!agent) return sendJson(res, 404, { agent_id: disableMatch[1], disabled: false });
    if (!principalAllowsOrg(principal, agent.org_id)) return sendOrgForbidden(res);
    if (!(await auditAttempt(deps, principal, 'agent.disable', agent.agent_id, agent.org_id))) return;
    const disabled = await deps.agents.disableAgent(agent.agent_id);
    await auditOutcome(deps, principal, 'agent.disable', agent.agent_id, disabled ? 'SUCCESS' : 'NOOP', agent.org_id, { disabled });
    sendJson(res, disabled ? 200 : 404, { agent_id: agent.agent_id, disabled });
    return;
  }

  const credentialsMatch = AGENT_CREDENTIALS_RE.exec(path);
  if (credentialsMatch?.[1] && req.method === 'GET') {
    if (!requireScope(res, principal, 'agents:read')) return;
    const agent = await deps.agents.getAgent(credentialsMatch[1]);
    if (!agent) return sendJson(res, 404, { error: 'AGENT_NOT_FOUND' });
    if (!principalAllowsOrg(principal, agent.org_id)) return sendOrgForbidden(res);
    const credentials = await deps.agents.listCredentials(agent.agent_id);
    sendJson(res, 200, { agent_id: agent.agent_id, count: credentials.length, credentials });
    return;
  }

  if (credentialsMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'agents:write')) return;
    const agent = await deps.agents.getAgent(credentialsMatch[1]);
    if (!agent) return sendJson(res, 404, { error: 'AGENT_NOT_FOUND' });
    if (!principalAllowsOrg(principal, agent.org_id)) return sendOrgForbidden(res);
    const body = await readObject(req, res, deps);
    if (!body) return;
    if (
      deps.config.requireSignedAgentAuth &&
      body.generate_signing_key !== true &&
      (body.signing_public_key === undefined || body.signing_public_key === null || body.signing_public_key === '')
    ) {
      sendJson(res, 400, {
        error: 'SIGNING_KEY_REQUIRED',
        message: 'This gateway requires request signing; provide signing_public_key or generate_signing_key.',
      });
      return;
    }
    if (!(await auditAttempt(deps, principal, 'agent_credential.issue', agent.agent_id, agent.org_id))) return;
    try {
      const issued = await deps.agents.issueCredential(agent.agent_id, {
        scopes: body.scopes === undefined ? undefined : optionalStringArray(body.scopes, 'scopes'),
        expires_in_seconds: expirySeconds(deps.config, optionalNumber(body.expires_in_seconds, 'expires_in_seconds')),
        signing_public_key: optionalString(body.signing_public_key, 'signing_public_key'),
        generate_signing_key: body.generate_signing_key === true,
      });
      await auditOutcome(deps, principal, 'agent_credential.issue', issued.credential_id, 'SUCCESS', agent.org_id, {
        agent_id: agent.agent_id,
        request_signing: issued.signing_public_key !== null,
      });
      sendJson(res, 201, {
        agent_id: agent.agent_id,
        credential_id: issued.credential_id,
        token: issued.token,
        token_notice: 'The token is shown only once. Store it in a secret manager.',
        signing_public_key: issued.signing_public_key,
        ...(issued.signing_private_key === null ? {} : {
          signing_private_key: issued.signing_private_key,
          signing_private_key_notice: 'The signing private key is shown only once. Store it in a secret manager.',
        }),
      });
    } catch (error) {
      await auditOutcome(deps, principal, 'agent_credential.issue', agent.agent_id, 'FAILED', agent.org_id, {
        error: (error as Error).message,
      });
      sendJson(res, 400, { error: (error as Error).message });
    }
    return;
  }

  const credentialRevokeMatch = AGENT_CREDENTIAL_REVOKE_RE.exec(path);
  if (credentialRevokeMatch?.[1] && credentialRevokeMatch[2] && req.method === 'POST') {
    if (!requireScope(res, principal, 'agents:write')) return;
    const agent = await deps.agents.getAgent(credentialRevokeMatch[1]);
    if (!agent) return sendJson(res, 404, { credential_id: credentialRevokeMatch[2], revoked: false });
    if (!principalAllowsOrg(principal, agent.org_id)) return sendOrgForbidden(res);
    if (!(await auditAttempt(deps, principal, 'agent_credential.revoke', credentialRevokeMatch[2], agent.org_id))) return;
    const revoked = await deps.agents.revokeCredential(agent.agent_id, credentialRevokeMatch[2]);
    await auditOutcome(deps, principal, 'agent_credential.revoke', credentialRevokeMatch[2], revoked ? 'SUCCESS' : 'NOT_FOUND', agent.org_id, {
      revoked,
    });
    sendJson(res, revoked ? 200 : 404, { credential_id: credentialRevokeMatch[2], revoked });
    return;
  }

  if (path === '/v1/admin/admin-credentials' && req.method === 'GET') {
    if (!requireScope(res, principal, 'admin_credentials:read')) return;
    if (!requireGlobal(res, principal)) return;
    const credentials = await deps.admins.listCredentials();
    sendJson(res, 200, { count: credentials.length, credentials });
    return;
  }

  if (path === '/v1/admin/admin-credentials' && req.method === 'POST') {
    if (!requireScope(res, principal, 'admin_credentials:write')) return;
    if (!requireGlobal(res, principal)) return;
    const body = await readObject(req, res, deps);
    if (!body) return;
    const targetOrg = optionalString(body.org_id, 'org_id');
    if (!(await auditAttempt(deps, principal, 'admin_credential.issue', optionalString(body.admin_id, 'admin_id'), targetOrg))) return;
    try {
      const issued = await deps.admins.issueCredential({
        admin_id: requireString(body.admin_id, 'admin_id'),
        scopes: optionalStringArray(body.scopes, 'scopes'),
        name: optionalString(body.name, 'name') ?? undefined,
        org_id: targetOrg,
        expires_in_seconds: expirySeconds(deps.config, optionalNumber(body.expires_in_seconds, 'expires_in_seconds')),
      });
      await auditOutcome(deps, principal, 'admin_credential.issue', issued.credential_id, 'SUCCESS', targetOrg, {
        admin_id: body.admin_id,
        org_id: targetOrg,
      });
      sendJson(res, 201, {
        admin_id: body.admin_id,
        credential_id: issued.credential_id,
        org_id: targetOrg,
        token: issued.token,
        token_notice: 'The token is shown only once. Store it in a secret manager.',
      });
    } catch (error) {
      await auditOutcome(deps, principal, 'admin_credential.issue', String(body.admin_id), 'FAILED', targetOrg, {
        error: (error as Error).message,
      });
      sendJson(res, 400, { error: (error as Error).message });
    }
    return;
  }

  const adminRevokeMatch = ADMIN_CREDENTIAL_REVOKE_RE.exec(path);
  if (adminRevokeMatch?.[1] && req.method === 'POST') {
    if (!requireScope(res, principal, 'admin_credentials:write')) return;
    if (!requireGlobal(res, principal)) return;
    if (!(await auditAttempt(deps, principal, 'admin_credential.revoke', adminRevokeMatch[1], null))) return;
    const revoked = await deps.admins.revokeCredential(adminRevokeMatch[1]);
    await auditOutcome(deps, principal, 'admin_credential.revoke', adminRevokeMatch[1], revoked ? 'SUCCESS' : 'NOT_FOUND', null, {
      revoked,
    });
    sendJson(res, revoked ? 200 : 404, { credential_id: adminRevokeMatch[1], revoked });
    return;
  }

  sendJson(res, 404, { error: 'NOT_FOUND' });
}

async function registerPermission(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
  principal: AdminPrincipal,
  now: Date,
): Promise<void> {
  const body = await readObject(req, res, deps);
  if (!body) return;

  for (const key of Object.keys(body)) {
    if (key !== 'payload' && key !== 'signature') {
      sendJson(res, 400, { error: 'INVALID_PERMISSION', message: `Unknown field: ${key}` });
      return;
    }
  }
  if (typeof body.signature !== 'string') {
    sendJson(res, 400, { error: 'INVALID_PERMISSION', message: 'signature is required.' });
    return;
  }
  const payload = body.payload;
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    sendJson(res, 400, { error: 'INVALID_PERMISSION', message: 'payload must be an object.' });
    return;
  }
  const keyId = (payload as Record<string, unknown>).key_id;
  const orgId = (payload as Record<string, unknown>).org_id;
  if (typeof keyId !== 'string') {
    sendJson(res, 400, { error: 'INVALID_PERMISSION', message: 'payload.key_id is required.' });
    return;
  }
  if (typeof orgId !== 'string' || !ORG_ID_RE.test(orgId)) {
    sendJson(res, 400, { error: 'INVALID_PERMISSION', message: 'payload.org_id is required.' });
    return;
  }
  if (!principalAllowsOrg(principal, orgId)) return sendOrgForbidden(res);

  const resolved = await deps.issuerKeys.resolve(keyId, now);
  if (!resolved.ok) {
    sendJson(res, 400, { error: resolved.code, message: resolved.message });
    return;
  }

  const verified = verifySignedPermissionWithResolver(
    { payload, signature: body.signature } as SignedPermission,
    () => ({ ok: true, key: resolved.key }),
    { checkTime: false, now },
  );
  if (!verified.ok) {
    sendJson(res, 400, { error: verified.code, message: verified.message });
    return;
  }

  if (!(await auditAttempt(deps, principal, 'permission.register', verified.payload.permission_id, orgId))) return;
  try {
    const result = await deps.permissions.register({ payload: verified.payload, signature: body.signature });
    if (!result.created && result.record.signature !== body.signature) {
      await auditOutcome(deps, principal, 'permission.register', verified.payload.permission_id, 'CONFLICT', orgId, {});
      sendJson(res, 409, {
        error: 'PERMISSION_ID_CONFLICT',
        message: 'This permission_id is already registered with different signed content.',
      });
      return;
    }
    await auditOutcome(deps, principal, 'permission.register', verified.payload.permission_id, 'SUCCESS', orgId, {
      created: result.created,
    });
    sendJson(res, result.created ? 201 : 200, {
      permission_id: verified.payload.permission_id,
      created: result.created,
      permission: publicPermission(result.record),
    });
  } catch (error) {
    await auditOutcome(deps, principal, 'permission.register', verified.payload.permission_id, 'FAILED', orgId, {
      error: (error as Error).message,
    });
    sendJson(res, 500, { error: 'PERMISSION_REGISTER_FAILED' });
  }
}

async function auditAttempt(
  deps: AdminDeps,
  principal: AdminPrincipal,
  action: string,
  target: string | null,
  chainOrg: string | null,
): Promise<boolean> {
  try {
    await deps.adminAudit.append({
      chain_id: adminChainId(principal, chainOrg),
      org_id: chainOrg,
      admin_id: principal.admin_id,
      credential_id: principal.credential_id,
      action,
      target,
      outcome: 'ATTEMPT',
      details: {},
    });
    return true;
  } catch (error) {
    (deps.log ?? (() => undefined))('error', 'admin audit append failed; refusing admin mutation', {
      error: String(error),
      action,
    });
    return false;
  }
}

async function auditOutcome(
  deps: AdminDeps,
  principal: AdminPrincipal,
  action: string,
  target: string | null,
  outcome: string,
  chainOrg: string | null,
  details: Record<string, unknown>,
): Promise<void> {
  try {
    await deps.adminAudit.append({
      chain_id: adminChainId(principal, chainOrg),
      org_id: chainOrg,
      admin_id: principal.admin_id,
      credential_id: principal.credential_id,
      action,
      target,
      outcome,
      details,
    });
  } catch (error) {
    (deps.log ?? (() => undefined))('error', 'admin audit outcome append failed', {
      error: String(error),
      action,
      outcome,
    });
  }
}

function adminChainId(principal: AdminPrincipal, chainOrg: string | null): string {
  return chainOrg ?? principal.org_id ?? 'global';
}

function publicPermission(record: PermissionRecord): Record<string, unknown> {
  return {
    permission_id: record.permission_id,
    org_id: record.org_id,
    agent_id: record.agent_id,
    task_id: record.task_id,
    permission: record.permission,
    actions: record.actions,
    issuer: record.issuer,
    issued_at: record.issued_at,
    expires_at: record.expires_at,
    max_uses: record.max_uses,
    uses: record.uses,
    revoked_at: record.revoked_at,
    key_id: record.key_id,
  };
}

function publicIssuerKey(record: {
  key_id: string;
  public_key: string;
  status: string;
  not_before: string | null;
  not_after: string | null;
  created_at: string;
  retired_at: string | null;
  revoked_at: string | null;
}): Record<string, unknown> {
  return {
    key_id: record.key_id,
    public_key: record.public_key,
    status: record.status,
    not_before: record.not_before,
    not_after: record.not_after,
    created_at: record.created_at,
    retired_at: record.retired_at,
    revoked_at: record.revoked_at,
  };
}

function requireScope(res: ServerResponse, principal: AdminPrincipal, required: string): boolean {
  if (adminHasScope(principal, required)) return true;
  sendJson(res, 403, { error: 'FORBIDDEN', required_scope: required });
  return false;
}

function requireGlobal(res: ServerResponse, principal: AdminPrincipal): boolean {
  if (principal.org_id === null) return true;
  sendJson(res, 403, { error: 'GLOBAL_ADMIN_REQUIRED' });
  return false;
}

function principalAllowsOrg(principal: AdminPrincipal, orgId: string): boolean {
  return principal.org_id === null || principal.org_id === orgId;
}

type OrgResolution = { ok: true; orgId: string } | { ok: false; code: 'ORG_ID_REQUIRED' | 'INVALID_ORG_ID' | 'FORBIDDEN' };

function resolveOrg(url: URL, principal: AdminPrincipal): OrgResolution {
  const raw = url.searchParams.get('org_id');
  if (raw === null) {
    if (principal.org_id !== null) return { ok: true, orgId: principal.org_id };
    return { ok: false, code: 'ORG_ID_REQUIRED' };
  }
  if (!ORG_ID_RE.test(raw)) return { ok: false, code: 'INVALID_ORG_ID' };
  if (!principalAllowsOrg(principal, raw)) return { ok: false, code: 'FORBIDDEN' };
  return { ok: true, orgId: raw };
}

type ChainResolution = { ok: true; chainId: string } | { ok: false; code: 'FORBIDDEN' | 'INVALID_ORG_ID' };

function resolveAdminChain(url: URL, principal: AdminPrincipal): ChainResolution {
  const raw = url.searchParams.get('org_id');
  if (raw !== null && !ORG_ID_RE.test(raw)) return { ok: false, code: 'INVALID_ORG_ID' };
  if (principal.org_id !== null) {
    if (raw !== null && raw !== principal.org_id) return { ok: false, code: 'FORBIDDEN' };
    return { ok: true, chainId: principal.org_id };
  }
  return { ok: true, chainId: raw ?? 'global' };
}

function sendOrgError(res: ServerResponse, code: 'ORG_ID_REQUIRED' | 'INVALID_ORG_ID' | 'FORBIDDEN'): void {
  if (code === 'FORBIDDEN') return sendOrgForbidden(res);
  sendJson(res, code === 'ORG_ID_REQUIRED' ? 400 : 400, { error: code });
}

function sendOrgForbidden(res: ServerResponse): void {
  sendJson(res, 403, { error: 'FORBIDDEN', message: 'Administrator credential is scoped to a different organization.' });
}

function expirySeconds(config: GatewayConfig, requested: number | null): number | null {
  if (requested !== null) return requested;
  return config.requireCredentialExpiry ? config.defaultCredentialTtlSeconds : null;
}

function requireOrg(url: URL): string | null {
  const orgId = url.searchParams.get('org_id');
  return orgId && ORG_ID_RE.test(orgId) ? orgId : null;
}

function optionalOrg(url: URL): string | null | undefined {
  const raw = url.searchParams.get('org_id');
  if (raw === null) return null;
  return ORG_ID_RE.test(raw) ? raw : undefined;
}

function limitParam(url: URL): number {
  const raw = Number(url.searchParams.get('limit') ?? '50');
  if (!Number.isFinite(raw)) return 50;
  return Math.min(Math.max(Math.trunc(raw), 1), 500);
}

async function readObject(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
): Promise<Record<string, unknown> | null> {
  let body: { value: unknown };
  try {
    body = await readJsonBody(req, deps.config.maxBodyBytes);
  } catch (error) {
    if (!(error instanceof HttpError)) throw error;
    sendJson(res, error.statusCode, { error: error.code, message: error.message });
    return null;
  }
  if (typeof body.value !== 'object' || body.value === null || Array.isArray(body.value)) {
    sendJson(res, 400, { error: 'INVALID_BODY', message: 'Body must be an object.' });
    return null;
  }
  return body.value as Record<string, unknown>;
}

async function readOptionalObject(
  req: IncomingMessage,
  res: ServerResponse,
  deps: AdminDeps,
): Promise<Record<string, unknown> | null> {
  const declared = Number(req.headers['content-length'] ?? '0');
  if (declared === 0 && req.headers['transfer-encoding'] === undefined) return {};
  return readObject(req, res, deps);
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0) throw new Error(`${field} must be a non-empty string.`);
  return value;
}

function optionalString(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new Error(`${field} must be a string.`);
  return value;
}

function optionalNumber(value: unknown, field: string): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'number' || !Number.isInteger(value)) throw new Error(`${field} must be an integer.`);
  return value;
}

function optionalStringArray(value: unknown, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
    throw new Error(`${field} must be an array of strings.`);
  }
  return value as string[];
}
