import { isIP } from 'node:net';

const PRIVATE_IPV4 =
  /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

/**
 * Service-to-service URLs that carry bearer tokens or secret material must be
 * encrypted in transit. Plain HTTP is only accepted for loopback or RFC1918 /
 * IPv6 private addresses, where the traffic does not leave the host or private
 * network. This prevents a production secrets broker or KMS endpoint from being
 * contacted in cleartext by accident.
 */
export function assertSecureEndpoint(url: string, label: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`${label} must be a valid URL.`);
  }
  if (parsed.protocol === 'https:') return;
  if (parsed.protocol !== 'http:') {
    throw new Error(`${label} must use http or https.`);
  }
  if (isPrivateHost(parsed.hostname)) return;
  throw new Error(`${label} must use https unless the host is loopback or private.`);
}

export function isPrivateHost(hostname: string): boolean {
  const value = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (value === 'localhost') return true;
  const family = isIP(value);
  if (family === 4) return PRIVATE_IPV4.test(value);
  if (family === 6) {
    return value === '::1' || /^f[cd]/.test(value) || /^fe[89ab]/.test(value);
  }
  return false;
}
