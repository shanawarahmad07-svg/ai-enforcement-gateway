import { generateKeyPairSync, randomUUID } from 'node:crypto';
import type { PermissionAction, PermissionPayload, SignedPermission } from './types.ts';
import { signPermission } from './crypto.ts';

export interface IssuerKeyPair {
  key_id: string;
  public_key_base64: string;
  private_key_pem: string;
}

/** Generates an Ed25519 issuer keypair. The private key is returned to the caller. */
export function generateIssuerKeyPair(keyId = 'issuer-dev-1'): IssuerKeyPair {
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(keyId)) throw new Error('Invalid issuer key id.');
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    key_id: keyId,
    public_key_base64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    private_key_pem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

export interface IssuePermissionInput {
  org_id: string;
  agent_id: string;
  task_id: string;
  permission: PermissionPayload['permission'];
  key_id: string;
  issuer?: string;
  actions?: PermissionAction[];
  objective?: string;
  issued_at?: Date;
  expires_at?: Date;
  max_uses?: number;
  nonce?: string;
  permission_id?: string;
}

export function buildPermissionPayload(input: IssuePermissionInput): PermissionPayload {
  const issuedAt = input.issued_at ?? new Date();
  const expiresAt = input.expires_at ?? new Date(issuedAt.getTime() + 24 * 60 * 60 * 1000);
  const payload: PermissionPayload = {
    version: 1,
    permission_id: input.permission_id ?? randomUUID(),
    org_id: input.org_id,
    agent_id: input.agent_id,
    task_id: input.task_id,
    permission: input.permission,
    actions: input.actions ?? ['send_email'],
    issued_at: issuedAt.toISOString(),
    expires_at: expiresAt.toISOString(),
    max_uses: input.max_uses ?? 1,
    issuer: input.issuer ?? 'local-issuer',
    key_id: input.key_id,
    nonce: input.nonce ?? randomUUID(),
  };
  if (input.objective !== undefined && input.objective.length > 0) {
    payload.objective = input.objective.slice(0, 500);
  }
  return payload;
}

export function issuePermission(payload: PermissionPayload, privateKeyPem: string): SignedPermission {
  return { payload, signature: signPermission(payload, privateKeyPem) };
}

export function publicKeysEnv(keys: Array<{ key_id: string; public_key_base64: string }>): string {
  return JSON.stringify(Object.fromEntries(keys.map((key) => [key.key_id, key.public_key_base64])));
}
