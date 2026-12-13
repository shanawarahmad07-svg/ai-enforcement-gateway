import type { ExecutionStatus } from '../types.ts';

/**
 * Explicit retry guidance for one enforcement outcome.
 *
 * The gateway never blind-retries a side effect. The only safe follow-up after
 * an ambiguous provider outcome is provider reconciliation by idempotency key;
 * a rejected provider call is not retryable as-is. This object is part of the
 * response so an agent host does not have to infer policy from an HTTP status.
 */
export interface RetryDirective {
  allowed: boolean;
  reconcile_required: boolean;
  reason: 'ALREADY_EXECUTED' | 'PROVIDER_REJECTED' | 'OUTCOME_UNKNOWN' | 'OUTCOME_PENDING' | 'NOT_EXECUTED';
}

export function retryDirective(status: ExecutionStatus): RetryDirective {
  switch (status) {
    case 'EXECUTED':
      return { allowed: false, reconcile_required: false, reason: 'ALREADY_EXECUTED' };
    case 'FAILED':
      return { allowed: false, reconcile_required: false, reason: 'PROVIDER_REJECTED' };
    case 'UNKNOWN':
      return { allowed: false, reconcile_required: true, reason: 'OUTCOME_UNKNOWN' };
    case 'PENDING':
      return { allowed: false, reconcile_required: true, reason: 'OUTCOME_PENDING' };
    case 'NOT_EXECUTED':
    default:
      return { allowed: false, reconcile_required: false, reason: 'NOT_EXECUTED' };
  }
}
