import { createPublicKey, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { GatewayConfig } from '../config.ts';

/**
 * Trusted issuer public keys. Format for PERMISSION_PUBLIC_KEYS:
 *   {"issuer-key-1": "<base64 SPKI DER>"}
 * PEM values are also accepted. A file path may be supplied instead.
 */
export function loadPublicKeys(
  env: NodeJS.ProcessEnv = process.env,
): Map<string, KeyObject> {
  const keys = loadPublicKeysOptional(env);
  if (!keys) {
    throw new Error(
      'PERMISSION_PUBLIC_KEYS or PERMISSION_PUBLIC_KEYS_PATH is required. Refusing to start without a trusted permission issuer key.',
    );
  }
  return keys;
}

/** Returns null when no bootstrap public keys are configured. */
export function loadPublicKeysOptional(
  env: NodeJS.ProcessEnv = process.env,
): Map<string, KeyObject> | null {
  let raw: string | undefined;
  if (env.PERMISSION_PUBLIC_KEYS) {
    raw = env.PERMISSION_PUBLIC_KEYS;
  } else if (env.PERMISSION_PUBLIC_KEYS_PATH) {
    raw = readFileSync(env.PERMISSION_PUBLIC_KEYS_PATH, 'utf8');
  }
  if (!raw) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Permission public keys must be valid JSON.');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Permission public keys must be a JSON object of key_id => key material.');
  }

  const keys = new Map<string, KeyObject>();
  for (const [keyId, material] of Object.entries(parsed as Record<string, unknown>)) {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(keyId)) throw new Error(`Invalid permission key id: ${keyId}`);
    if (typeof material !== 'string' || material.length === 0) {
      throw new Error(`Public key ${keyId} must be a non-empty string.`);
    }
    keys.set(keyId, parsePublicKey(material, keyId));
  }
  if (keys.size === 0) throw new Error('At least one permission public key is required.');
  return keys;
}

export function parsePublicKey(material: string, keyId = 'key'): KeyObject {
  try {
    const key = material.includes('BEGIN PUBLIC KEY')
      ? createPublicKey(material)
      : createPublicKey({ key: Buffer.from(material, 'base64'), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('not Ed25519');
    return key;
  } catch (error) {
    throw new Error(`Public key ${keyId} is not a valid Ed25519 SPKI/PEM key: ${(error as Error).message}`);
  }
}

export type PermissionDeps = Pick<GatewayConfig, 'databaseUrl' | 'pgliteDataDir'>;
