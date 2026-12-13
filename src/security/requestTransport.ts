import type { IncomingMessage } from 'node:http';
import type { GatewayConfig } from '../config.ts';
import { isIpAllowed } from './ip.ts';

/**
 * True when the request arrived over TLS we terminated ourselves, or when a
 * trusted proxy terminated TLS and told us so with X-Forwarded-Proto.
 *
 * Forwarded headers are only believed from a configured proxy range. Without
 * that check, any client could claim `https` and receive HSTS or bypass the
 * "not behind a proxy" guard.
 */
export function isSecureRequest(req: IncomingMessage, config: GatewayConfig): boolean {
  if (config.tls !== null) return true;
  if (!config.trustProxyTlsTermination) return false;
  if (!isTrustedProxy(req, config)) return false;
  return firstHeader(req.headers['x-forwarded-proto'])?.toLowerCase() === 'https';
}

export function isTrustedProxy(req: IncomingMessage, config: GatewayConfig): boolean {
  if (config.trustedProxyCidrs.length === 0) return true;
  return isIpAllowed(req.socket.remoteAddress, config.trustedProxyCidrs);
}

/**
 * The address an authorization decision should use for IP pinning and
 * per-source rate limiting.
 *
 * Without a trusted proxy this is the transport peer. Behind a trusted proxy it
 * walks `X-Forwarded-For` from the right, skipping configured proxy addresses;
 * the first non-proxy address is the client the nearest proxy appended. Entries
 * further left are attacker-controlled and are never returned. If every entry is
 * a trusted proxy, the transport peer is used rather than guessing.
 */
export function clientIp(req: IncomingMessage, config: GatewayConfig): string | null {
  const peer = req.socket.remoteAddress ?? null;
  if (!config.trustProxyTlsTermination) return peer;
  if (config.trustedProxyCidrs.length === 0) return peer;
  if (!isTrustedProxy(req, config)) return peer;

  const raw = req.headers['x-forwarded-for'];
  const value = Array.isArray(raw) ? raw.join(',') : raw;
  if (value === undefined || value.trim() === '') return peer;

  const chain = value
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  for (let index = chain.length - 1; index >= 0; index -= 1) {
    const candidate = chain[index]!;
    if (!isIpAllowed(candidate, config.trustedProxyCidrs)) return candidate;
  }
  return peer;
}

function firstHeader(value: string | string[] | undefined): string | undefined {
  const raw = Array.isArray(value) ? value[0] : value;
  return raw?.split(',')[0]?.trim();
}
