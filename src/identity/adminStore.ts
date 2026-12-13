import type { Database, Row } from '../db/database.ts';
import {
  constantTimeEqualHex,
  generateToken,
  hashToken,
  hasScope,
  parseToken,
} from './tokens.ts';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ADMIN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export const ADMIN_SCOPES = [
  'audit:read',
  'audit:export',
  'coverage:read',
  'policy:read',
  'metrics:read',
  'permissions:read',
  'permissions:write',
  'operations:read',
  'operations:write',
  'issuer_keys:read',
  'issuer_keys:write',
  'agents:read',
  'agents:write',
  'supervision:read',
  'supervision:write',
  'approvals:read',
  'approvals:write',
  'admin_audit:read',
  'admin_credentials:read',
  'admin_credentials:write',
  '*',
] as const;

export type AdminScope = (typeof ADMIN_SCOPES)[number];

export type AdminAuthFailureCode =
  | 'ADMIN_CREDENTIAL_INVALID'
  | 'ADMIN_CREDENTIAL_REVOKED'
  | 'ADMIN_CREDENTIAL_EXPIRED';

export interface AdminPrincipal {
  admin_id: string;
  credential_id: string;
  scopes: string[];
  /** null means a global administrator; otherwise restricted to this organization. */
  org_id: string | null;
}

export type AdminAuthResult =
  | { ok: true; principal: AdminPrincipal }
  | { ok: false; code: AdminAuthFailureCode; message: string };

export interface IssuedAdminCredential {
  credential_id: string;
  token: string;
}

export class AdminStore {
  private readonly db: Database;
  private readonly pepper: string;
  private readonly previousPepper: string | null;

  constructor(db: Database, pepper: string, previousPepper: string | null = null) {
    if (pepper.length < 32) throw new Error('Credential pepper must be at least 32 characters.');
    if (previousPepper !== null && previousPepper.length < 32) {
      throw new Error('Previous credential pepper must be at least 32 characters.');
    }
    this.db = db;
    this.pepper = pepper;
    this.previousPepper = previousPepper;
  }

  /** Seeds a bootstrap administrator credential. Existing rows are not overwritten. */
  async bootstrap(
    token: string,
    scopes: string[] = ['*'],
    options: { orgId?: string | null; expiresInSeconds?: number | null } = {},
  ): Promise<void> {
    const parsed = parseToken('adm', token);
    if (!parsed) throw new Error('ADMIN_BOOTSTRAP_TOKEN must use the adm_<uuid>_<secret> format.');
    validateAdminScopes(scopes);
    const expiresAt =
      options.expiresInSeconds === undefined || options.expiresInSeconds === null
        ? null
        : new Date(Date.now() + options.expiresInSeconds * 1000).toISOString();
    await this.db.query(
      `INSERT INTO admin_credentials (credential_id, admin_id, name, key_hash, scopes, org_id, expires_at)
       VALUES ($1,'bootstrap','bootstrap administrator',$2,$3::jsonb,$4,$5)
       ON CONFLICT (credential_id) DO NOTHING`,
      [
        parsed.credential_id,
        hashToken(token, this.pepper),
        JSON.stringify(scopes),
        options.orgId ?? null,
        expiresAt,
      ],
    );
  }

  async count(): Promise<number> {
    const rows = await this.db.query(`SELECT count(*)::int AS count FROM admin_credentials`);
    return Number(rows[0]?.count ?? 0);
  }

  async authenticate(token: string, now: Date): Promise<AdminAuthResult> {
    const parsed = parseToken('adm', token);
    if (!parsed) return { ok: false, code: 'ADMIN_CREDENTIAL_INVALID', message: 'Administrator credential is malformed.' };

    const row = await this.findRow(parsed.credential_id);
    if (!row) return { ok: false, code: 'ADMIN_CREDENTIAL_INVALID', message: 'Administrator credential is not recognized.' };

    const presented = hashToken(token, this.pepper);
    let matchedPrevious = false;
    if (!constantTimeEqualHex(presented, String(row.key_hash))) {
      if (this.previousPepper === null) {
        return { ok: false, code: 'ADMIN_CREDENTIAL_INVALID', message: 'Administrator credential is not recognized.' };
      }
      const previous = hashToken(token, this.previousPepper);
      if (!constantTimeEqualHex(previous, String(row.key_hash))) {
        return { ok: false, code: 'ADMIN_CREDENTIAL_INVALID', message: 'Administrator credential is not recognized.' };
      }
      matchedPrevious = true;
    }
    if (row.revoked_at !== null && row.revoked_at !== undefined) {
      return { ok: false, code: 'ADMIN_CREDENTIAL_REVOKED', message: 'Administrator credential has been revoked.' };
    }
    if (row.expires_at !== null && row.expires_at !== undefined) {
      if (Date.parse(String(row.expires_at)) <= now.getTime()) {
        return { ok: false, code: 'ADMIN_CREDENTIAL_EXPIRED', message: 'Administrator credential has expired.' };
      }
    }
    if (matchedPrevious) {
      // Opportunistic pepper rotation: the old pepper still verifies until the
      // credential naturally rehashes on a successful authentication.
      await this.db
        .query(`UPDATE admin_credentials SET key_hash = $2 WHERE credential_id = $1`, [
          parsed.credential_id,
          presented,
        ])
        .catch(() => undefined);
    }
    await this.markUsed(parsed.credential_id, now);
    return {
      ok: true,
      principal: {
        admin_id: String(row.admin_id),
        credential_id: String(row.credential_id),
        scopes: stringArray(parseJson(row.scopes)),
        org_id: row.org_id === null || row.org_id === undefined ? null : String(row.org_id),
      },
    };
  }

  async issueCredential(input: {
    admin_id: string;
    scopes: string[];
    name?: string;
    org_id?: string | null;
    expires_in_seconds?: number | null;
  }): Promise<IssuedAdminCredential> {
    if (!ADMIN_ID_RE.test(input.admin_id)) throw new Error('Invalid admin_id.');
    if (input.org_id !== undefined && input.org_id !== null && !ADMIN_ID_RE.test(input.org_id)) {
      throw new Error('Invalid org_id.');
    }
    validateAdminScopes(input.scopes);
    let expiresAt: string | null = null;
    if (input.expires_in_seconds !== undefined && input.expires_in_seconds !== null) {
      if (!Number.isInteger(input.expires_in_seconds) || input.expires_in_seconds <= 0) {
        throw new Error('expires_in_seconds must be a positive integer.');
      }
      if (input.expires_in_seconds > 365 * 24 * 60 * 60) {
        throw new Error('expires_in_seconds must not exceed 365 days.');
      }
      expiresAt = new Date(Date.now() + input.expires_in_seconds * 1000).toISOString();
    }

    const { credential_id, token } = generateToken('adm');
    await this.db.query(
      `INSERT INTO admin_credentials (credential_id, admin_id, name, key_hash, scopes, org_id, expires_at)
       VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)`,
      [
        credential_id,
        input.admin_id,
        input.name ?? null,
        hashToken(token, this.pepper),
        JSON.stringify(input.scopes),
        input.org_id ?? null,
        expiresAt,
      ],
    );
    return { credential_id, token };
  }

  async revokeCredential(credentialId: string): Promise<boolean> {
    if (!UUID_RE.test(credentialId)) return false;
    const rows = await this.db.query(
      `UPDATE admin_credentials SET revoked_at = now()
       WHERE credential_id = $1 AND revoked_at IS NULL
       RETURNING credential_id`,
      [credentialId],
    );
    return rows.length > 0;
  }

  async listCredentials(): Promise<Array<Record<string, unknown>>> {
    const rows = await this.db.query(
      `SELECT credential_id, admin_id, name, scopes, org_id, expires_at, revoked_at, created_at, last_used_at
       FROM admin_credentials ORDER BY created_at DESC LIMIT 500`,
    );
    return rows.map((row) => ({
      credential_id: row.credential_id,
      admin_id: row.admin_id,
      name: row.name,
      scopes: parseJson(row.scopes),
      org_id: row.org_id === null ? null : row.org_id,
      expires_at: row.expires_at === null ? null : toIso(row.expires_at),
      revoked_at: row.revoked_at === null ? null : toIso(row.revoked_at),
      created_at: toIso(row.created_at),
      last_used_at: row.last_used_at === null ? null : toIso(row.last_used_at),
    }));
  }

  private async findRow(credentialId: string): Promise<Row | null> {
    const rows = await this.db.query(
      `SELECT credential_id, admin_id, key_hash, scopes, org_id, expires_at, revoked_at
       FROM admin_credentials WHERE credential_id = $1`,
      [credentialId],
    );
    return rows[0] ?? null;
  }

  private async markUsed(credentialId: string, now: Date): Promise<void> {
    await this.db
      .query(`UPDATE admin_credentials SET last_used_at = $2 WHERE credential_id = $1`, [credentialId, now.toISOString()])
      .catch(() => undefined);
  }
}

export function adminHasScope(principal: AdminPrincipal, scope: string): boolean {
  return hasScope(principal.scopes, scope);
}

export function validateAdminScopes(scopes: string[]): void {
  if (scopes.length === 0) throw new Error('At least one administrator scope is required.');
  const allowed = new Set<string>(ADMIN_SCOPES);
  for (const scope of scopes) {
    if (!allowed.has(scope)) throw new Error(`Unsupported administrator scope: ${scope}`);
  }
}

function parseJson(value: unknown): unknown {
  if (typeof value === 'string') {
    try {
      return JSON.parse(value);
    } catch {
      return [];
    }
  }
  return value;
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

function toIso(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}
