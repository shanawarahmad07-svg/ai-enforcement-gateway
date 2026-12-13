import { isIPv4, isIPv6 } from 'node:net';

/**
 * Normalizes transport addresses. Node reports IPv4 clients on dual-stack
 * sockets as ::ffff:127.0.0.1, so that form is mapped back to IPv4.
 */
export function normalizeIp(value: string | undefined | null): string | null {
  if (!value) return null;
  let ip = value.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  if (ip.startsWith('::ffff:') && isIPv4(ip.slice(7))) return ip.slice(7);
  if (isIPv4(ip)) return ip;
  if (isIPv6(ip)) return ip.toLowerCase();
  return null;
}

/**
 * Optional agent IP pinning. An empty allow-list means "not configured".
 * Exact addresses and CIDR ranges are supported for both IPv4 and IPv6.
 * IPv4-mapped IPv6 ranges are compared as IPv4 only when the rule is IPv4.
 */
export function isIpAllowed(remoteIp: string | undefined | null, allowed: string[]): boolean {
  if (allowed.length === 0) return true;
  const ip = normalizeIp(remoteIp);
  if (!ip) return false;
  for (const entry of allowed) {
    const rule = entry.trim();
    if (rule.length === 0) continue;
    if (rule.includes('/')) {
      if (cidrMatch(ip, rule)) return true;
      continue;
    }
    if (normalizeIp(rule) === ip) return true;
  }
  return false;
}

/** Validates a configured IP allow-list entry (exact address or CIDR). */
export function isValidIpRule(rule: string): boolean {
  const value = rule.trim();
  if (value.length === 0) return false;
  if (!value.includes('/')) return normalizeIp(value) !== null;
  const separator = value.lastIndexOf('/');
  const network = value.slice(0, separator);
  const bits = Number(value.slice(separator + 1));
  if (isIPv4(network)) return Number.isInteger(bits) && bits >= 0 && bits <= 32;
  if (isIPv6(network)) return Number.isInteger(bits) && bits >= 0 && bits <= 128;
  return false;
}

function cidrMatch(ip: string, cidr: string): boolean {
  const separator = cidr.lastIndexOf('/');
  if (separator <= 0) return false;
  const network = cidr.slice(0, separator);
  const bits = Number(cidr.slice(separator + 1));

  if (isIPv4(network)) {
    if (!isIPv4(ip)) return false;
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
  }

  if (isIPv6(network)) {
    if (!isIPv6(ip)) return false;
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
    const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(128 - bits);
    return (ipv6ToBigInt(ip) & mask) === (ipv6ToBigInt(network) & mask);
  }

  return false;
}

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, part) => ((acc << 8) + Number(part)) >>> 0, 0) >>> 0;
}

/** Converts an IPv6 address (including `::` compression and embedded IPv4) to a 128-bit integer. */
export function ipv6ToBigInt(ip: string): bigint {
  let value = ip.toLowerCase();

  // Split off an embedded IPv4 suffix and convert it into two hex groups.
  const lastColon = value.lastIndexOf(':');
  const tail = value.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isIPv4(tail)) throw new Error('Invalid embedded IPv4 address.');
    const octets = tail.split('.').map(Number);
    value =
      value.slice(0, lastColon + 1) +
      ((octets[0]! << 8) | octets[1]!).toString(16) +
      ':' +
      ((octets[2]! << 8) | octets[3]!).toString(16);
  }

  const halves = value.split('::');
  if (halves.length > 2) throw new Error('Invalid IPv6 address.');
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 && head.length !== 8) throw new Error('Invalid IPv6 address.');
  if (missing < 0) throw new Error('Invalid IPv6 address.');
  const groups = [...head, ...Array<string>(missing).fill('0'), ...rest];

  let result = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) throw new Error('Invalid IPv6 address.');
    result = (result << 16n) | BigInt(parseInt(group, 16));
  }
  return result;
}
