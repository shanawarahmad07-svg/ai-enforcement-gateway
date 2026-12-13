import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

export type TokenPrefix = 'aeg' | 'adm';

const UUID_SOURCE = '[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const SECRET_SOURCE = '[A-Za-z0-9_-]{32,128}';

export interface ParsedToken {
  prefix: TokenPrefix;
  credential_id: string;
  secret: string;
  token: string;
}

/**
 * Generates a self-identifying credential token:
 *   aeg_<credential-uuid>_<256-bit secret>
 * The secret is shown once to the caller and is stored only as a peppered hash.
 */
export function generateToken(prefix: TokenPrefix, credentialId: string = randomUUID()): {
  credential_id: string;
  token: string;
} {
  if (!new RegExp(`^${UUID_SOURCE}$`, 'i').test(credentialId)) {
    throw new Error('credential_id must be a UUID.');
  }
  const secret = randomBytes(32).toString('base64url');
  return { credential_id: credentialId, token: `${prefix}_${credentialId}_${secret}` };
}

export function parseToken(prefix: TokenPrefix, token: string): ParsedToken | null {
  const match = new RegExp(`^${prefix}_(${UUID_SOURCE})_(${SECRET_SOURCE})$`, 'i').exec(token);
  if (!match?.[1] || !match[2]) return null;
  return {
    prefix,
    credential_id: match[1].toLowerCase(),
    secret: match[2],
    token,
  };
}

/** Returns only a non-sensitive hint for logs. Never includes the secret. */
export function tokenPrefixHint(token: string): string {
  return token.length <= 12 ? '[redacted]' : `${token.slice(0, 12)}...`;
}

/** Peppered hash. The pepper is a server-side secret and is never stored with the token. */
export function hashToken(token: string, pepper: string): string {
  if (pepper.length < 32) throw new Error('Credential pepper must be at least 32 characters.');
  return createHmac('sha256', pepper).update(token, 'utf8').digest('hex');
}

export function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  const left = Buffer.from(a, 'hex');
  const right = Buffer.from(b, 'hex');
  if (left.length !== right.length || left.length === 0) return false;
  return timingSafeEqual(left, right);
}

/** Scope helpers. A principal holding "*" has every scope. */
export function hasScope(scopes: string[], required: string): boolean {
  return scopes.includes('*') || scopes.includes(required);
}
