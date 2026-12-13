import type { SendEmailArgs } from '../types.ts';

export interface GmailSendResult {
  status: 'EXECUTED' | 'FAILED' | 'UNKNOWN';
  provider_message_id?: string;
  error_code?: string;
  downstream_latency_ms: number;
}

export type GmailLookupResult =
  | { found: true; provider_message_id: string }
  | { found: false }
  | { found: null; error_code: string };

/**
 * Executes an authorized send using the gateway-held credential.
 * The credential is never returned to or logged for the calling agent.
 *
 * Every send carries the operation id as a provider idempotency key. This lets
 * reconciliation determine whether an ambiguous outcome actually created a
 * message, instead of guessing.
 */
export class GmailClient {
  private readonly baseUrl: string;
  private readonly sendEndpoint: string;
  private readonly lookupEndpoint: string;
  private readonly credential: string;
  private readonly timeoutMs: number;

  constructor(baseUrl: string, credential: string, timeoutMs: number) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.sendEndpoint = `${this.baseUrl}/gmail/v1/users/me/messages/send`;
    this.lookupEndpoint = `${this.baseUrl}/gmail/v1/users/me/messages`;
    this.credential = credential;
    this.timeoutMs = timeoutMs;
  }

  async send(args: SendEmailArgs, idempotencyKey: string): Promise<GmailSendResult> {
    const started = performance.now();
    try {
      const response = await fetch(this.sendEndpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.credential}`,
          'content-type': 'application/json',
          'x-aeg-idempotency-key': idempotencyKey,
        },
        body: JSON.stringify(args),
        // Never forward the provider bearer token through a redirect.
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const latency = roundMs(performance.now() - started);

      if (response.ok) {
        let messageId: string | undefined;
        try {
          const payload = (await response.json()) as { id?: unknown };
          if (typeof payload.id === 'string') messageId = payload.id;
        } catch {
          // A 2xx means the provider accepted the message even if its body is unparsable.
        }
        const result: GmailSendResult = { status: 'EXECUTED', downstream_latency_ms: latency };
        if (messageId) result.provider_message_id = messageId;
        return result;
      }

      // A 5xx may have executed server-side. Treat it as UNKNOWN; never auto-retry.
      if (response.status >= 500) {
        return { status: 'UNKNOWN', error_code: `DOWNSTREAM_HTTP_${response.status}`, downstream_latency_ms: latency };
      }
      if (response.status === 408) {
        return { status: 'UNKNOWN', error_code: 'DOWNSTREAM_HTTP_408', downstream_latency_ms: latency };
      }
      return { status: 'FAILED', error_code: `DOWNSTREAM_HTTP_${response.status}`, downstream_latency_ms: latency };
    } catch (error) {
      const latency = roundMs(performance.now() - started);
      const name = (error as Error).name;
      const code = name === 'TimeoutError' ? 'DOWNSTREAM_TIMEOUT' : 'DOWNSTREAM_UNAVAILABLE';
      return { status: 'UNKNOWN', error_code: code, downstream_latency_ms: latency };
    }
  }

  /** Queries the provider for a message created with a given idempotency key. */
  async lookup(idempotencyKey: string): Promise<GmailLookupResult> {
    try {
      const url = `${this.lookupEndpoint}?clientRequestId=${encodeURIComponent(idempotencyKey)}`;
      const response = await fetch(url, {
        headers: { authorization: `Bearer ${this.credential}`, accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (response.status === 404) return { found: false };
      if (response.status >= 500) return { found: null, error_code: `DOWNSTREAM_HTTP_${response.status}` };
      if (!response.ok) return { found: null, error_code: `DOWNSTREAM_HTTP_${response.status}` };
      const payload = (await response.json()) as { id?: unknown };
      if (typeof payload.id !== 'string') return { found: null, error_code: 'DOWNSTREAM_INVALID_RESPONSE' };
      return { found: true, provider_message_id: payload.id };
    } catch (error) {
      const code = (error as Error).name === 'TimeoutError' ? 'DOWNSTREAM_TIMEOUT' : 'DOWNSTREAM_UNAVAILABLE';
      return { found: null, error_code: code };
    }
  }

  /** Exposed for diagnostics without revealing the credential. */
  get host(): string {
    return this.baseUrl;
  }
}

function roundMs(value: number): number {
  return Math.round(value * 1000) / 1000;
}
