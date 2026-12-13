import { randomBytes } from 'node:crypto';

/**
 * Minimal in-process metrics registry.
 *
 * The gateway does not ship a vendor SDK. It keeps bounded counters and
 * latency aggregates so an operator can scrape them from the authenticated
 * admin endpoint and feed any monitoring system. All labels are from a fixed
 * set (route class, status, decision, reason code), never from user input, so
 * cardinality cannot be driven by an attacker.
 */

export interface MetricsSnapshot {
  requests_total: number;
  requests_by_status: Record<string, number>;
  decisions_total: number;
  decisions_by_reason: Record<string, number>;
  request_duration_ms_sum: number;
  request_duration_ms_count: number;
  request_duration_ms_max: number;
  started_at: string;
}

const MAX_REASON_KEYS = 64;

export class MetricsRegistry {
  private readonly startedAt = new Date().toISOString();
  private requestsTotal = 0;
  private decisionsTotal = 0;
  private durationSum = 0;
  private durationCount = 0;
  private durationMax = 0;
  private readonly statusCounts = new Map<string, number>();
  private readonly reasonCounts = new Map<string, number>();

  recordRequest(status: number, durationMs: number): void {
    this.requestsTotal += 1;
    const key = `${Math.floor(status / 100)}xx`;
    this.statusCounts.set(key, (this.statusCounts.get(key) ?? 0) + 1);
    if (Number.isFinite(durationMs) && durationMs >= 0) {
      this.durationSum += durationMs;
      this.durationCount += 1;
      if (durationMs > this.durationMax) this.durationMax = durationMs;
    }
  }

  recordDecision(reasonCode: string): void {
    this.decisionsTotal += 1;
    const reason = reasonCode.slice(0, 64);
    const existing = this.reasonCounts.get(reason) ?? 0;
    if (existing === 0 && this.reasonCounts.size >= MAX_REASON_KEYS) {
      const overflow = 'OTHER';
      this.reasonCounts.set(overflow, (this.reasonCounts.get(overflow) ?? 0) + 1);
      return;
    }
    this.reasonCounts.set(reason, existing + 1);
  }

  snapshot(): MetricsSnapshot {
    return {
      requests_total: this.requestsTotal,
      requests_by_status: Object.fromEntries([...this.statusCounts.entries()].sort()),
      decisions_total: this.decisionsTotal,
      decisions_by_reason: Object.fromEntries([...this.reasonCounts.entries()].sort()),
      request_duration_ms_sum: Number(this.durationSum.toFixed(3)),
      request_duration_ms_count: this.durationCount,
      request_duration_ms_max: Number(this.durationMax.toFixed(3)),
      started_at: this.startedAt,
    };
  }
}

/** Prometheus text exposition of the same snapshot. */
export function renderPrometheus(snapshot: MetricsSnapshot): string {
  const lines: string[] = [];
  lines.push('# HELP aeg_requests_total Total HTTP requests handled by the gateway.');
  lines.push('# TYPE aeg_requests_total counter');
  lines.push(`aeg_requests_total ${snapshot.requests_total}`);
  for (const [status, count] of Object.entries(snapshot.requests_by_status)) {
    lines.push(`aeg_requests_by_status{class="${status}"} ${count}`);
  }
  lines.push('# HELP aeg_decisions_total Total enforcement decisions emitted.');
  lines.push('# TYPE aeg_decisions_total counter');
  lines.push(`aeg_decisions_total ${snapshot.decisions_total}`);
  for (const [reason, count] of Object.entries(snapshot.decisions_by_reason)) {
    lines.push(`aeg_decisions_by_reason{reason="${reason.replace(/"/g, '')}"} ${count}`);
  }
  lines.push('# HELP aeg_request_duration_ms_request_duration_sum Cumulative request duration.');
  lines.push('# TYPE aeg_request_duration_ms summary');
  lines.push(`aeg_request_duration_ms_sum ${snapshot.request_duration_ms_sum}`);
  lines.push(`aeg_request_duration_ms_count ${snapshot.request_duration_ms_count}`);
  lines.push(`aeg_request_duration_ms_max ${snapshot.request_duration_ms_max}`);
  return `${lines.join('\n')}\n`;
}

/**
 * W3C Trace Context propagation. A valid inbound `traceparent` is continued;
 * otherwise a new trace id is minted. The id is echoed in the response header
 * and attached to audit detail as `trace_id`.
 */
export interface TraceContext {
  trace_id: string;
  span_id: string;
  parent_span_id: string | null;
  traceparent: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ZERO_TRACE = '0'.repeat(32);
const ZERO_SPAN = '0'.repeat(16);

export function startTrace(inbound: string | undefined): TraceContext {
  const traceId = randomBytes(16).toString('hex');
  const spanId = randomBytes(8).toString('hex');
  if (typeof inbound === 'string') {
    const match = TRACEPARENT_RE.exec(inbound.trim());
    if (match && match[1] !== ZERO_TRACE && match[2] !== ZERO_SPAN) {
      const continuedTraceId = match[1]!;
      return {
        trace_id: continuedTraceId,
        span_id: spanId,
        parent_span_id: match[2]!,
        traceparent: `00-${continuedTraceId}-${spanId}-01`,
      };
    }
  }
  return {
    trace_id: traceId,
    span_id: spanId,
    parent_span_id: null,
    traceparent: `00-${traceId}-${spanId}-01`,
  };
}
