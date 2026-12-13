import { createPrivateKey, sign, verify, type KeyObject } from 'node:crypto';
import type { PermissionPayload, SignedPermission } from './types.ts';
import { PERMISSION_ACTIONS, type PermissionAction } from './types.ts';
import { canonicalJson } from '../util/canonical.ts';

export const MAX_PERMISSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const TASK_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export class PermissionValidationError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'PermissionValidationError';
    this.code = code;
  }
}

export interface VerifyOptions {
  now?: Date;
  checkTime?: boolean;
}

export type VerifyResult =
  | { ok: true; payload: PermissionPayload }
  | { ok: false; code: string; message: string };

export function validatePermissionPayload(raw: unknown): PermissionPayload {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'Permission payload must be an object.');
  }
  const value = raw as Record<string, unknown>;
  const allowed = [
    'version',
    'permission_id',
    'org_id',
    'agent_id',
    'task_id',
    'objective',
    'permission',
    'actions',
    'issued_at',
    'expires_at',
    'max_uses',
    'issuer',
    'key_id',
    'nonce',
  ];
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw new PermissionValidationError('PERMISSION_INVALID', `Unknown permission field: ${key}`);
    }
  }

  if (value.version !== 1) throw new PermissionValidationError('PERMISSION_INVALID', 'Unsupported permission version.');
  const permissionId = requireString(value.permission_id, 'permission_id', 64);
  if (!UUID_RE.test(permissionId)) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'permission_id must be a UUID.');
  }
  const orgId = requireString(value.org_id, 'org_id', 128);
  const agentId = requireString(value.agent_id, 'agent_id', 128);
  const taskId = requireString(value.task_id, 'task_id', 128);
  if (!TASK_ID_RE.test(taskId)) throw new PermissionValidationError('PERMISSION_INVALID', 'Invalid task_id.');
  if (!ID_RE.test(orgId) || !ID_RE.test(agentId)) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'Invalid org_id or agent_id.');
  }

  if (value.permission !== 'draft_only' && value.permission !== 'send_allowed') {
    throw new PermissionValidationError('PERMISSION_INVALID', 'Unsupported permission value.');
  }

  if (!Array.isArray(value.actions) || value.actions.length === 0) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'actions must be a non-empty array.');
  }
  const actions: PermissionAction[] = [];
  for (const action of value.actions) {
    if (typeof action !== 'string' || !(PERMISSION_ACTIONS as readonly string[]).includes(action)) {
      throw new PermissionValidationError('PERMISSION_INVALID', 'actions contains an unsupported action.');
    }
    if (!actions.includes(action as PermissionAction)) actions.push(action as PermissionAction);
  }

  const issuedAt = requireTimestamp(value.issued_at, 'issued_at');
  const expiresAt = requireTimestamp(value.expires_at, 'expires_at');
  if (expiresAt <= issuedAt) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'expires_at must be after issued_at.');
  }
  if (expiresAt - issuedAt > MAX_PERMISSION_TTL_MS) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'Permission lifetime exceeds 30 days.');
  }

  const maxUses = value.max_uses;
  if (typeof maxUses !== 'number' || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
    throw new PermissionValidationError('PERMISSION_INVALID', 'max_uses must be an integer between 1 and 1000.');
  }

  const issuer = requireString(value.issuer, 'issuer', 128);
  const keyId = requireString(value.key_id, 'key_id', 128);
  if (!ID_RE.test(keyId)) throw new PermissionValidationError('PERMISSION_INVALID', 'Invalid key_id.');
  const nonce = requireString(value.nonce, 'nonce', 256);
  if (nonce.length < 16) throw new PermissionValidationError('PERMISSION_INVALID', 'nonce is too short.');

  const payload: PermissionPayload = {
    version: 1,
    permission_id: permissionId,
    org_id: orgId,
    agent_id: agentId,
    task_id: taskId,
    permission: value.permission,
    actions,
    issued_at: new Date(issuedAt).toISOString(),
    expires_at: new Date(expiresAt).toISOString(),
    max_uses: maxUses,
    issuer,
    key_id: keyId,
    nonce,
  };
  if (typeof value.objective === 'string' && value.objective.length > 0) {
    payload.objective = value.objective.slice(0, 500);
  }
  return payload;
}

export function signPermission(payload: PermissionPayload, privateKey: KeyObject | string): string {
  const key = typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  return sign(null, Buffer.from(canonicalJson(payload), 'utf8'), key).toString('base64url');
}

export type KeyResolver = (
  keyId: string,
  now: Date,
) =>
  | { ok: true; key: KeyObject }
  | { ok: false; code: string; message: string };

/** Verifies against an in-memory key map. Retained for unit tests and tooling. */
export function verifySignedPermission(
  signed: SignedPermission,
  publicKeys: Map<string, KeyObject>,
  options: VerifyOptions = {},
): VerifyResult {
  return verifySignedPermissionWithResolver(
    signed,
    (keyId) => {
      const key = publicKeys.get(keyId);
      return key
        ? { ok: true, key }
        : { ok: false, code: 'PERMISSION_KEY_UNKNOWN', message: 'Permission was signed by an unknown key.' };
    },
    options,
  );
}

/**
 * Verifies a signed permission using a key resolver that can enforce lifecycle
 * state (revoked/expired/not-yet-valid) in addition to the key material.
 */
export function verifySignedPermissionWithResolver(
  signed: SignedPermission,
  resolveKey: KeyResolver,
  options: VerifyOptions = {},
): VerifyResult {
  let payload: PermissionPayload;
  try {
    payload = validatePermissionPayload(signed.payload);
  } catch (error) {
    if (error instanceof PermissionValidationError) return { ok: false, code: error.code, message: error.message };
    return { ok: false, code: 'PERMISSION_INVALID', message: 'Permission payload is invalid.' };
  }

  // Ed25519 signatures are exactly 64 bytes; base64url is exactly 86 chars.
  // Rejecting other shapes prevents algorithm confusion and malformed input.
  if (
    typeof signed.signature !== 'string' ||
    signed.signature.length !== 86 ||
    !/^[A-Za-z0-9_-]+$/.test(signed.signature)
  ) {
    return { ok: false, code: 'PERMISSION_SIGNATURE_INVALID', message: 'Permission signature is missing or malformed.' };
  }

  const now = options.now ?? new Date();
  const resolved = resolveKey(payload.key_id, now);
  if (!resolved.ok) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }

  let signatureValid = false;
  try {
    signatureValid = verify(
      null,
      Buffer.from(canonicalJson(payload), 'utf8'),
      resolved.key,
      Buffer.from(signed.signature, 'base64url'),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    return { ok: false, code: 'PERMISSION_SIGNATURE_INVALID', message: 'Permission signature verification failed.' };
  }

  if (options.checkTime === false) return { ok: true, payload };

  const nowMs = now.getTime();
  if (Date.parse(payload.expires_at) <= nowMs) {
    return { ok: false, code: 'PERMISSION_EXPIRED', message: 'Permission has expired.' };
  }
  if (Date.parse(payload.issued_at) > nowMs + CLOCK_SKEW_MS) {
    return { ok: false, code: 'PERMISSION_INVALID', message: 'Permission issued_at is in the future.' };
  }
  return { ok: true, payload };
}

function requireString(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) {
    throw new PermissionValidationError('PERMISSION_INVALID', `${field} must be a non-empty string.`);
  }
  return value;
}

function requireTimestamp(value: unknown, field: string): number {
  if (typeof value !== 'string') {
    throw new PermissionValidationError('PERMISSION_INVALID', `${field} must be an ISO-8601 timestamp.`);
  }
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) {
    throw new PermissionValidationError('PERMISSION_INVALID', `${field} must be an ISO-8601 timestamp.`);
  }
  return parsed;
}
