import { randomUUID } from 'node:crypto';
import type { Decision, ExecutionStatus } from '../types.ts';
import {
  isRecord,
  type AuthorizationDecision,
  type ToolTransport,
} from '../tools/contract.ts';
import { checkBaseUrl } from '../util/url.ts';
import { createPublicKey } from 'node:crypto';
import { verifySignedDecision } from '../security/decisionSigning.ts';

const TOOL_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
const EXECUTION_STATUSES: readonly ExecutionStatus[] = [
  'PENDING',
  'NOT_EXECUTED',
  'EXECUTED',
  'FAILED',
  'UNKNOWN',
];

export class SdkConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SdkConfigurationError';
  }
}

export interface EnforcementClientOptions {
  /** Gateway base URL. Must be HTTPS unless it targets loopback. */
  baseUrl: string;
  /** Agent credential. Never logged or returned by this client. */
  token: string;
  /** Hard timeout for a single enforcement call. */
  timeoutMs?: number;
  /** Injectable for tests; defaults to global fetch. */
  fetch?: typeof fetch;
  /** Optional idempotency-key factory used when the caller omits one. */
  idempotencyKeyFactory?: () => string;
  /**
   * PEM-encoded Ed25519 public key of the gateway decision signer. When set,
   * every parsed decision must carry a valid signature or it becomes a BLOCK.
   */
  decisionPublicKey?: string;
  /** Optional expected key id; a mismatch is a signature failure. */
  decisionKeyId?: string;
}

export interface InvokeToolInput {
  tool: string;
  task_id: string;
  permission_id: string;
  arguments: Record<string, unknown>;
  idempotency_key?: string;
  /** Documentation only; the gateway derives the real transport. */
  transport?: ToolTransport;
}

/**
 * Minimal, fail-closed SDK client for the enforcement gateway.
 *
 * There is deliberately no local "allow" fallback. Network failures, timeouts,
 * non-JSON responses, unexpected statuses and internally inconsistent decisions
 * all produce a normalized BLOCK decision. Redirects are refused so the bearer
 * credential cannot leak to another origin.
 */
export class EnforcementClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly idempotencyKeyFactory: () => string;
  private readonly decisionPublicKey: string | null;
  private readonly decisionKeyId: string | null;

  constructor(options: EnforcementClientOptions) {
    assertBaseUrl(options.baseUrl);
    if (typeof options.token !== 'string' || options.token.length === 0) {
      throw new SdkConfigurationError('An agent token is required.');
    }
    const timeoutMs = options.timeoutMs ?? 5_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new SdkConfigurationError('timeoutMs must be a positive number.');
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.token = options.token;
    this.timeoutMs = timeoutMs;
    this.fetchImpl = options.fetch ?? fetch;
    this.idempotencyKeyFactory = options.idempotencyKeyFactory ?? (() => `idem_${randomUUID()}`);
    this.decisionPublicKey = options.decisionPublicKey ?? null;
    this.decisionKeyId = options.decisionKeyId ?? null;
    if (this.decisionPublicKey !== null) {
      try {
        const key = createPublicKey(this.decisionPublicKey);
        if (key.asymmetricKeyType !== 'ed25519') {
          throw new Error('not ed25519');
        }
      } catch {
        throw new SdkConfigurationError('decisionPublicKey must be a PEM-encoded Ed25519 public key.');
      }
    }
  }

  async invoke(input: InvokeToolInput): Promise<AuthorizationDecision> {
    if (!TOOL_NAME_RE.test(input.tool)) {
      return failClosed('TOOL_NAME_INVALID', 'The tool name is not a valid registered-tool identifier.');
    }
    if (typeof input.task_id !== 'string' || typeof input.permission_id !== 'string') {
      return failClosed('INPUT_INVALID', 'task_id and permission_id are required strings.');
    }
    const idempotencyKey = input.idempotency_key ?? this.idempotencyKeyFactory();

    let response: Response;
    try {
      response = await this.fetchImpl(
        new URL(`/v1/tools/${encodeURIComponent(input.tool)}`, this.baseUrl),
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${this.token}`,
            'content-type': 'application/json',
            'idempotency-key': idempotencyKey,
          },
          body: JSON.stringify({
            task_id: input.task_id,
            permission_id: input.permission_id,
            arguments: input.arguments,
          }),
          redirect: 'error',
          signal: AbortSignal.timeout(this.timeoutMs),
        },
      );
    } catch (error) {
      const name = (error as Error).name;
      const timeout = name === 'TimeoutError' || name === 'AbortError';
      return failClosed(
        timeout ? 'GATEWAY_TIMEOUT' : 'GATEWAY_UNREACHABLE',
        timeout
          ? 'The enforcement gateway did not answer before the timeout; execution is refused (fail closed).'
          : 'The enforcement gateway is unreachable; execution is refused (fail closed).',
      );
    }

    let text: string;
    try {
      text = await response.text();
    } catch {
      return failClosed('GATEWAY_RESPONSE_INVALID', 'The gateway response could not be read; execution is refused.');
    }

    return this.verifyDecision(parseDecision(response.status, text));
  }

  private verifyDecision(decision: AuthorizationDecision): AuthorizationDecision {
    if (this.decisionPublicKey === null) return decision;
    if (!isRecord(decision.body) || typeof decision.body.decision !== 'string') return decision;

    const check = verifySignedDecision(decision.body, this.decisionPublicKey, this.decisionKeyId);
    if (check.ok) return decision;

    return failClosed(
      'DECISION_SIGNATURE_INVALID',
      `The gateway decision signature is missing or invalid (${check.reason ?? 'unknown'}); execution is refused (fail closed).`,
      decision.body,
    );
  }
}

function parseDecision(status: number, text: string): AuthorizationDecision {
  let parsed: unknown;
  try {
    parsed = text === '' ? null : JSON.parse(text);
  } catch {
    return failClosed(
      'GATEWAY_RESPONSE_INVALID',
      `The gateway returned a non-JSON response (HTTP ${status}); execution is refused.`,
    );
  }
  if (!isRecord(parsed)) {
    return failClosed(
      status >= 500 ? 'GATEWAY_ERROR' : 'GATEWAY_RESPONSE_INVALID',
      `The gateway returned an invalid enforcement response (HTTP ${status}); execution is refused.`,
    );
  }

  const rawDecision = parsed.decision;
  if (rawDecision !== 'ALLOW' && rawDecision !== 'BLOCK' && rawDecision !== 'REQUIRE_APPROVAL') {
    return failClosed(
      status >= 500 ? 'GATEWAY_ERROR' : 'GATEWAY_RESPONSE_INVALID',
      `The gateway response has no valid decision (HTTP ${status}); execution is refused.`,
      parsed,
    );
  }
  const decision = rawDecision as Decision;

  const executionStatus =
    typeof parsed.execution_status === 'string' &&
    EXECUTION_STATUSES.includes(parsed.execution_status as ExecutionStatus)
      ? (parsed.execution_status as ExecutionStatus)
      : null;

  if (decision === 'ALLOW') {
    // An ALLOW is accepted only on a 2xx response and only when it is
    // internally consistent. Any doubt becomes a BLOCK; the SDK never upgrades
    // a malformed or error-status response.
    if (executionStatus === 'UNKNOWN') {
      return failClosed(
        'GATEWAY_OUTCOME_UNKNOWN',
        'The gateway authorized the action but the provider outcome is unknown. Do not retry blindly; reconcile provider status first.',
        parsed,
      );
    }
    if (status < 200 || status >= 300) {
      return failClosed(
        'GATEWAY_RESPONSE_INVALID',
        `The gateway returned ALLOW with HTTP ${status}; execution is refused (fail closed).`,
        parsed,
      );
    }
    if (parsed.authorized !== true || executionStatus === null) {
      return failClosed(
        'GATEWAY_RESPONSE_INVALID',
        'The gateway returned an inconsistent ALLOW decision; execution is refused (fail closed).',
        parsed,
      );
    }
    if (parsed.executed === true && executionStatus !== 'EXECUTED') {
      return failClosed(
        'GATEWAY_RESPONSE_INVALID',
        'The gateway reported execution without a confirmed status; execution is refused (fail closed).',
        parsed,
      );
    }
    if (parsed.executed !== true && executionStatus === 'EXECUTED') {
      return failClosed(
        'GATEWAY_RESPONSE_INVALID',
        'The gateway reported EXECUTED without confirmation; execution is refused (fail closed).',
        parsed,
      );
    }
  }

  const normalizedStatus: ExecutionStatus =
    decision === 'ALLOW' ? (executionStatus as ExecutionStatus) : 'NOT_EXECUTED';

  return {
    decision,
    authorized: decision === 'ALLOW' && parsed.authorized === true,
    executed: decision === 'ALLOW' && parsed.authorized === true && parsed.executed === true,
    execution_status: normalizedStatus,
    reason_code:
      typeof parsed.reason_code === 'string' && parsed.reason_code.length > 0
        ? parsed.reason_code
        : decision === 'ALLOW'
          ? 'GATEWAY_RESPONSE_INVALID'
          : 'BLOCKED',
    reason_human:
      typeof parsed.reason_human === 'string' && parsed.reason_human.length > 0
        ? parsed.reason_human
        : 'The gateway returned no human-readable reason.',
    event_id: stringOrNull(parsed.event_id),
    execution_event_id: stringOrNull(parsed.execution_event_id),
    operation_id: stringOrNull(parsed.operation_id),
    permission_id: stringOrNull(parsed.permission_id),
    idempotent_replay: parsed.idempotent_replay === true,
    retry: retryFromBody(parsed.retry),
    body: parsed,
  };
}

function failClosed(
  reasonCode: string,
  reasonHuman: string,
  body: Record<string, unknown> = {},
): AuthorizationDecision {
  return {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: reasonCode,
    reason_human: reasonHuman,
    event_id: null,
    execution_event_id: null,
    operation_id: null,
    permission_id: null,
    idempotent_replay: false,
    retry:
      reasonCode === 'GATEWAY_OUTCOME_UNKNOWN'
        ? { allowed: false, reconcile_required: true, reason: 'OUTCOME_UNKNOWN' }
        : { allowed: false, reconcile_required: false, reason: 'NOT_EXECUTED' },
    body,
  };
}

function retryFromBody(value: unknown): {
  allowed: boolean;
  reconcile_required: boolean;
  reason: string;
} {
  if (
    isRecord(value) &&
    typeof value.allowed === 'boolean' &&
    typeof value.reconcile_required === 'boolean' &&
    typeof value.reason === 'string'
  ) {
    return {
      allowed: value.allowed,
      reconcile_required: value.reconcile_required,
      reason: value.reason,
    };
  }
  return { allowed: false, reconcile_required: false, reason: 'NOT_EXECUTED' };
}

function stringOrNull(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

function assertBaseUrl(value: string): void {
  const check = checkBaseUrl(value);
  if (!check.ok) {
    throw new SdkConfigurationError(`baseUrl ${check.reason}.`);
  }
}
