import { verify, type KeyObject } from 'node:crypto';

export const SIGNATURE_AUTH_SCHEME = 'AEG-Signature';
export const SIGNATURE_VERSION = 'AEG-REQUEST-V1';
export const SIGNATURE_MAX_SKEW_SECONDS = 300;
const UUID_SOURCE = '[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const NONCE_RE = /^[A-Za-z0-9._:-]{16,128}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export interface ParsedSignatureAuth {
  credentialId: string;
}

export function parseSignatureAuthorization(header: string | string[] | undefined): ParsedSignatureAuth | null {
  if (typeof header !== 'string') return null;
  const match = new RegExp(`^${SIGNATURE_AUTH_SCHEME} (${UUID_SOURCE})$`, 'i').exec(header.trim());
  if (!match?.[1]) return null;
  return { credentialId: match[1].toLowerCase() };
}

export function buildRequestSigningString(input: {
  method: string;
  path: string;
  timestamp: string;
  nonce: string;
  bodyHash: string;
}): string {
  return [
    SIGNATURE_VERSION,
    input.method.toUpperCase(),
    input.path,
    input.timestamp,
    input.nonce,
    input.bodyHash,
  ].join('\n');
}

export type SignatureVerification =
  | { ok: true }
  | { ok: false; code: 'REQUEST_TIMESTAMP_INVALID' | 'REQUEST_NONCE_INVALID' | 'REQUEST_SIGNATURE_INVALID'; message: string };

export function verifyRequestSignature(input: {
  publicKey: KeyObject;
  method: string;
  path: string;
  timestamp: string | undefined;
  nonce: string | undefined;
  signature: string | undefined;
  bodyHash: string;
  now: Date;
}): SignatureVerification {
  if (!input.timestamp || !/^\d{1,12}$/.test(input.timestamp)) {
    return { ok: false, code: 'REQUEST_TIMESTAMP_INVALID', message: 'X-AEG-Timestamp must be Unix seconds.' };
  }
  const timestampSeconds = Number(input.timestamp);
  const skew = Math.abs(Math.floor(input.now.getTime() / 1000) - timestampSeconds);
  if (!Number.isFinite(timestampSeconds) || skew > SIGNATURE_MAX_SKEW_SECONDS) {
    return {
      ok: false,
      code: 'REQUEST_TIMESTAMP_INVALID',
      message: `Request timestamp is outside the ${SIGNATURE_MAX_SKEW_SECONDS}-second replay window.`,
    };
  }

  if (!input.nonce || !NONCE_RE.test(input.nonce)) {
    return { ok: false, code: 'REQUEST_NONCE_INVALID', message: 'X-AEG-Nonce is missing or malformed.' };
  }

  // Ed25519 signatures are exactly 64 bytes; base64url encoding is 86 chars.
  // Rejecting other shapes prevents algorithm-confusion and malformed-key input.
  if (!input.signature || input.signature.length !== 86 || !BASE64URL_RE.test(input.signature)) {
    return { ok: false, code: 'REQUEST_SIGNATURE_INVALID', message: 'X-AEG-Signature is missing or malformed.' };
  }

  const canonical = buildRequestSigningString({
    method: input.method,
    path: input.path,
    timestamp: input.timestamp,
    nonce: input.nonce,
    bodyHash: input.bodyHash,
  });

  try {
    const valid = verify(
      null,
      Buffer.from(canonical, 'utf8'),
      input.publicKey,
      Buffer.from(input.signature, 'base64url'),
    );
    if (!valid) {
      return { ok: false, code: 'REQUEST_SIGNATURE_INVALID', message: 'Request signature verification failed.' };
    }
  } catch {
    return { ok: false, code: 'REQUEST_SIGNATURE_INVALID', message: 'Request signature verification failed.' };
  }
  return { ok: true };
}
