import { createPrivateKey, type KeyObject } from 'node:crypto';
import type { PermissionPayload, SignedPermission } from '../permissions/types.ts';
import { buildPermissionPayload } from '../permissions/issuer.ts';
import { signPermission, validatePermissionPayload } from '../permissions/crypto.ts';
import { assertSecureEndpoint } from '../util/transport.ts';

const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const BASE64URL_64_BYTES = /^[A-Za-z0-9_-]{86}$/;

export interface PermissionSigner {
  sign(payload: PermissionPayload): Promise<string>;
}

/**
 * Signer that delegates to an external HSM/KMS broker over HTTPS. The issuer
 * process holds only a short-lived bearer token, never private key material.
 */
export class HttpPermissionSigner implements PermissionSigner {
  private readonly url: string;
  private readonly token: string;
  private readonly timeoutMs: number;

  constructor(url: string, token: string, timeoutMs = 5_000) {
    assertSecureEndpoint(url, 'Signer URL');
    if (token.length < 16) throw new Error('Signer token must be at least 16 characters.');
    this.url = url;
    this.token = token;
    this.timeoutMs = timeoutMs;
  }

  async sign(payload: PermissionPayload): Promise<string> {
    let response: Response;
    try {
      response = await fetch(this.url, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.token}`,
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify({ payload }),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      throw new Error('External signer is unavailable.');
    }
    if (!response.ok) throw new Error(`External signer returned HTTP ${response.status}.`);
    const body = (await response.json()) as { signature?: unknown };
    if (typeof body.signature !== 'string' || !BASE64URL_64_BYTES.test(body.signature)) {
      throw new Error('External signer returned an invalid Ed25519 signature.');
    }
    return body.signature;
  }
}

export interface IssuePermissionRequest {
  org_id: string;
  agent_id: string;
  task_id: string;
  permission: 'draft_only' | 'send_allowed';
  actions?: string[];
  objective?: string;
  max_uses?: number;
  expires_in_seconds?: number;
  permission_id?: string;
  nonce?: string;
}

export interface IssuerServiceOptions {
  privateKeyPem?: string;
  passphrase?: string | null;
  signer?: PermissionSigner;
  keyId: string;
  issuer?: string;
  now?: () => Date;
}

/**
 * Signs permissions. This runs as a separate process from the gateway so the
 * gateway never holds issuer private key material. With a `signer`, even the
 * issuer process can avoid holding long-lived key material.
 */
export class IssuerService {
  private readonly privateKey: KeyObject | null;
  private readonly signer: PermissionSigner | null;
  private readonly keyId: string;
  private readonly issuer: string;
  private readonly now: () => Date;

  constructor(options: IssuerServiceOptions) {
    if (!ID_RE.test(options.keyId)) throw new Error('ISSUER_KEY_ID must be 1-128 characters of [A-Za-z0-9._:-].');
    this.keyId = options.keyId;
    this.issuer = options.issuer ?? 'issuer-service';
    this.now = options.now ?? (() => new Date());
    this.signer = options.signer ?? null;
    if (this.signer !== null) {
      this.privateKey = null;
    } else {
      if (!options.privateKeyPem) throw new Error('A private key or external signer is required.');
      this.privateKey = createPrivateKey(
        options.passphrase
          ? { key: options.privateKeyPem, passphrase: options.passphrase }
          : options.privateKeyPem,
      );
      if (this.privateKey.asymmetricKeyType !== 'ed25519') {
        throw new Error('Issuer private key must be Ed25519.');
      }
    }
  }

  async sign(raw: unknown): Promise<SignedPermission> {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
      throw new Error('Issuer request body must be an object.');
    }
    const request = raw as Record<string, unknown>;
    const allowed = [
      'org_id',
      'agent_id',
      'task_id',
      'permission',
      'actions',
      'objective',
      'max_uses',
      'expires_in_seconds',
      'permission_id',
      'nonce',
    ];
    for (const key of Object.keys(request)) {
      if (!allowed.includes(key)) throw new Error(`Unknown issuer request field: ${key}`);
    }

    const orgId = requiredId(request.org_id, 'org_id');
    const agentId = requiredId(request.agent_id, 'agent_id');
    const taskId = requiredId(request.task_id, 'task_id');
    if (request.permission !== 'draft_only' && request.permission !== 'send_allowed') {
      throw new Error('permission must be draft_only or send_allowed.');
    }

    const expiresIn = request.expires_in_seconds ?? 3_600;
    if (typeof expiresIn !== 'number' || !Number.isInteger(expiresIn) || expiresIn <= 0) {
      throw new Error('expires_in_seconds must be a positive integer.');
    }
    if (expiresIn > 30 * 24 * 60 * 60) {
      throw new Error('expires_in_seconds must not exceed 30 days.');
    }

    const maxUses = request.max_uses ?? 1;
    if (typeof maxUses !== 'number' || !Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
      throw new Error('max_uses must be an integer between 1 and 1000.');
    }

    let actions: string[] | undefined;
    if (request.actions !== undefined) {
      if (!Array.isArray(request.actions) || request.actions.length === 0) {
        throw new Error('actions must be a non-empty array.');
      }
      for (const action of request.actions) {
        if (action !== 'send_email') throw new Error('Phase 3 supports exactly one action: send_email.');
      }
      actions = request.actions as string[];
    }

    const now = this.now();
    const payload = buildPermissionPayload({
      org_id: orgId,
      agent_id: agentId,
      task_id: taskId,
      permission: request.permission,
      actions: actions as 'send_email'[] | undefined,
      objective: typeof request.objective === 'string' ? request.objective : undefined,
      max_uses: maxUses,
      issued_at: now,
      expires_at: new Date(now.getTime() + expiresIn * 1000),
      permission_id: typeof request.permission_id === 'string' ? request.permission_id : undefined,
      nonce: typeof request.nonce === 'string' ? request.nonce : undefined,
      key_id: this.keyId,
      issuer: this.issuer,
    });

    // Validate exactly the payload that will be signed.
    const validated: PermissionPayload = validatePermissionPayload(payload);
    const signature =
      this.signer !== null
        ? await this.signer.sign(validated)
        : signPermission(validated, this.privateKey as KeyObject);
    return { payload: validated, signature };
  }
}

function requiredId(value: unknown, field: string): string {
  if (typeof value !== 'string' || !ID_RE.test(value)) {
    throw new Error(`${field} must be 1-128 characters of [A-Za-z0-9._:-].`);
  }
  return value;
}
