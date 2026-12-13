/**
 * Shared transport trust rule for every component that carries a credential:
 * a bearer token is only sent over TLS, except over loopback for local
 * development. The SDK and the MCP stdio bridge must agree on this rule.
 */

export type BaseUrlCheck = { ok: true; url: URL } | { ok: false; reason: string };

export function isLoopbackHost(hostname: string): boolean {
  const value = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return value === 'localhost' || value === '127.0.0.1' || value === '::1';
}

export function checkBaseUrl(value: string): BaseUrlCheck {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { ok: false, reason: 'must be an absolute http(s) URL' };
  }
  if (url.protocol === 'https:') return { ok: true, url };
  if (url.protocol === 'http:' && isLoopbackHost(url.hostname)) return { ok: true, url };
  return {
    ok: false,
    reason:
      'must use https unless it points at loopback; a bearer credential is never sent over plaintext to another host',
  };
}
