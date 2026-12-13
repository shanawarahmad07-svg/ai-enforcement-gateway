import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';

import { canonicalJson } from '../util/canonical.ts';
import { sha256Hex } from '../util/hash.ts';

/**
 * Ed25519 signatures over enforcement decisions.
 *
 * A decision is signed with a dedicated gateway key so an SDK configured with
 * the matching public key can distinguish a genuine ALLOW from a response
 * forged or altered by an intermediary. The signature covers every field the
 * SDK trusts plus a signed-at timestamp; the key id is the truncated SHA-256
 * of the public key so key rotation is visible in the response.
 */

export const DECISION_SIGNATURE_FIELD = 'decision_signature';
export const DECISION_KEY_ID_FIELD = 'decision_key_id';
export const DECISION_SIGNED_AT_FIELD = 'decision_signed_at';

const SIGNATURE_FIELDS = [
  DECISION_SIGNATURE_FIELD,
  DECISION_KEY_ID_FIELD,
  DECISION_SIGNED_AT_FIELD,
] as const;

export interface DecisionSigner {
  readonly keyId: string;
  readonly publicKeyPem: string;
  sign(body: Record<string, unknown>): Record<string, unknown>;
}

export interface SignedDecisionCheck {
  ok: boolean;
  key_id: string | null;
  reason: string | null;
}

function publicKeyId(publicKeyPem: string): string {
  return sha256Hex(publicKeyPem).slice(0, 16);
}

function withoutSignatureFields(body: Record<string, unknown>): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...body };
  for (const field of SIGNATURE_FIELDS) delete copy[field];
  return copy;
}

function signingPayload(body: Record<string, unknown>, signedAt: string): string {
  return canonicalJson({ body: withoutSignatureFields(body), signed_at: signedAt });
}

export function createDecisionSigner(privateKeyPem: string): DecisionSigner {
  const privateKey: KeyObject = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('The decision signing key must be an Ed25519 private key.');
  }
  const publicKeyPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  const keyId = publicKeyId(publicKeyPem);

  return {
    keyId,
    publicKeyPem,
    sign(body: Record<string, unknown>): Record<string, unknown> {
      const signedAt = new Date().toISOString();
      const signature = sign(null, Buffer.from(signingPayload(body, signedAt), 'utf8'), privateKey);
      return {
        ...body,
        [DECISION_SIGNATURE_FIELD]: signature.toString('base64'),
        [DECISION_KEY_ID_FIELD]: keyId,
        [DECISION_SIGNED_AT_FIELD]: signedAt,
      };
    },
  };
}

/**
 * Verifies a signed decision body. When `expectedKeyId` is supplied it must
 * match both the body's key id and the id derived from the supplied key.
 */
export function verifySignedDecision(
  body: Record<string, unknown>,
  publicKeyPem: string,
  expectedKeyId?: string | null,
): SignedDecisionCheck {
  const signature = body[DECISION_SIGNATURE_FIELD];
  const keyId = body[DECISION_KEY_ID_FIELD];
  const signedAt = body[DECISION_SIGNED_AT_FIELD];

  if (typeof signature !== 'string' || typeof keyId !== 'string' || typeof signedAt !== 'string') {
    return { ok: false, key_id: null, reason: 'MISSING_SIGNATURE' };
  }

  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey(publicKeyPem);
  } catch {
    return { ok: false, key_id: keyId, reason: 'INVALID_PUBLIC_KEY' };
  }
  if (publicKey.asymmetricKeyType !== 'ed25519') {
    return { ok: false, key_id: keyId, reason: 'UNSUPPORTED_KEY_TYPE' };
  }

  const derivedKeyId = publicKeyId(publicKeyPem);
  if (keyId !== derivedKeyId) {
    return { ok: false, key_id: keyId, reason: 'KEY_ID_MISMATCH' };
  }
  if (expectedKeyId && expectedKeyId !== keyId) {
    return { ok: false, key_id: keyId, reason: 'UNEXPECTED_KEY_ID' };
  }

  let valid = false;
  try {
    valid = verify(
      null,
      Buffer.from(signingPayload(body, signedAt), 'utf8'),
      publicKey,
      Buffer.from(signature, 'base64'),
    );
  } catch {
    valid = false;
  }
  return { ok: valid, key_id: keyId, reason: valid ? null : 'SIGNATURE_INVALID' };
}

export function decisionKeyInfo(signer: DecisionSigner): {
  key_id: string;
  algorithm: 'Ed25519';
  public_key_pem: string;
} {
  return { key_id: signer.keyId, algorithm: 'Ed25519', public_key_pem: signer.publicKeyPem };
}
