import type { KeyObject } from 'node:crypto';
import type { Database, Row } from '../db/database.ts';
import { loadPublicKeysOptional, parsePublicKey } from './keys.ts';

export type IssuerKeyStatus = 'active' | 'retired' | 'revoked';

export interface IssuerKeyRecord {
  key_id: string;
  public_key: string;
  status: IssuerKeyStatus;
  not_before: string | null;
  not_after: string | null;
  created_at: string;
  retired_at: string | null;
  revoked_at: string | null;
}

export type IssuerKeyResolution =
  | { ok: true; key: KeyObject; record: IssuerKeyRecord }
  | { ok: false; code: 'PERMISSION_KEY_UNKNOWN' | 'ISSUER_KEY_REVOKED' | 'ISSUER_KEY_EXPIRED' | 'ISSUER_KEY_NOT_YET_VALID'; message: string };

const KEY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const RETIREMENT_GRACE_MS = 31 * 24 * 60 * 60 * 1000;

/**
 * PostgreSQL-backed issuer key registry.
 *
 * Lifecycle:
 *   active  - used for new permissions and verification.
 *   retired - no longer used for new permissions, but still verifies existing
 *             permissions until `not_after` (default: 31 days after retirement).
 *   revoked - rejected immediately, including permissions signed earlier.
 *
 * This is what lets a key rotation happen without invalidating legitimate
 * permissions that were signed before the rotation.
 */
export class IssuerKeyStore {
  private readonly db: Database;
  private readonly keyCache = new Map<string, KeyObject>();

  constructor(db: Database) {
    this.db = db;
  }

  async bootstrapFromEnv(env: NodeJS.ProcessEnv = process.env): Promise<void> {
    const keys = loadPublicKeysOptional(env);
    if (!keys) return;
    for (const [keyId, key] of keys) {
      const material = key.export({ type: 'spki', format: 'der' }).toString('base64');
      await this.db.query(
        `INSERT INTO issuer_keys (key_id, public_key, status)
         VALUES ($1,$2,'active')
         ON CONFLICT (key_id) DO NOTHING`,
        [keyId, material],
      );
    }
  }

  async count(): Promise<number> {
    const rows = await this.db.query(`SELECT count(*)::int AS count FROM issuer_keys`);
    return Number(rows[0]?.count ?? 0);
  }

  async register(input: {
    key_id: string;
    public_key: string;
    not_before?: string | null;
    not_after?: string | null;
  }): Promise<{ created: boolean; record: IssuerKeyRecord }> {
    if (!KEY_ID_RE.test(input.key_id)) throw new Error('key_id must be 1-128 characters of [A-Za-z0-9._:-].');
    const key = parsePublicKey(input.public_key, input.key_id);
    const material = key.export({ type: 'spki', format: 'der' }).toString('base64');
    const notBefore = normalizeOptionalTimestamp(input.not_before ?? null, 'not_before');
    const notAfter = normalizeOptionalTimestamp(input.not_after ?? null, 'not_after');
    if (notBefore && notAfter && Date.parse(notAfter) <= Date.parse(notBefore)) {
      throw new Error('not_after must be after not_before.');
    }

    const rows = await this.db.query(
      `INSERT INTO issuer_keys (key_id, public_key, status, not_before, not_after)
       VALUES ($1,$2,'active',$3,$4)
       ON CONFLICT (key_id) DO NOTHING
       RETURNING key_id`,
      [input.key_id, material, notBefore, notAfter],
    );
    const record = await this.get(input.key_id);
    if (!record) throw new Error('ISSUER_KEY_INSERT_FAILED');
    if (rows.length === 0 && record.public_key !== material) {
      throw new Error('ISSUER_KEY_CONFLICT');
    }
    this.keyCache.set(record.public_key, key);
    return { created: rows.length > 0, record };
  }

  async get(keyId: string): Promise<IssuerKeyRecord | null> {
    const rows = await this.db.query(`SELECT * FROM issuer_keys WHERE key_id = $1`, [keyId]);
    return rows[0] ? rowToRecord(rows[0]) : null;
  }

  async resolve(keyId: string, now: Date): Promise<IssuerKeyResolution> {
    const record = await this.get(keyId);
    if (!record) {
      return { ok: false, code: 'PERMISSION_KEY_UNKNOWN', message: 'Permission was signed by an unknown key.' };
    }
    if (record.status === 'revoked' || record.revoked_at !== null) {
      return { ok: false, code: 'ISSUER_KEY_REVOKED', message: 'Permission was signed by a revoked issuer key.' };
    }
    if (record.not_before !== null && now.getTime() < Date.parse(record.not_before)) {
      return {
        ok: false,
        code: 'ISSUER_KEY_NOT_YET_VALID',
        message: 'Permission was signed by an issuer key that is not yet valid.',
      };
    }
    if (record.not_after !== null && now.getTime() >= Date.parse(record.not_after)) {
      return { ok: false, code: 'ISSUER_KEY_EXPIRED', message: 'Permission was signed by an expired issuer key.' };
    }

    let key = this.keyCache.get(record.public_key);
    if (!key) {
      key = parsePublicKey(record.public_key, record.key_id);
      this.keyCache.set(record.public_key, key);
    }
    return { ok: true, key, record };
  }

  async retire(keyId: string, notAfter?: string | null): Promise<IssuerKeyRecord | null> {
    const defaultNotAfter = new Date(Date.now() + RETIREMENT_GRACE_MS).toISOString();
    const effectiveNotAfter =
      notAfter === undefined || notAfter === null ? defaultNotAfter : normalizeOptionalTimestamp(notAfter, 'not_after');
    const rows = await this.db.query(
      `UPDATE issuer_keys
       SET status = 'retired',
           retired_at = COALESCE(retired_at, now()),
           -- Preserve an existing (possibly later) validity window so retirement
           -- never invalidates a permission that is still legitimately valid.
           not_after = COALESCE(not_after, $2)
       WHERE key_id = $1 AND status <> 'revoked'
       RETURNING key_id`,
      [keyId, effectiveNotAfter],
    );
    return rows.length > 0 ? this.get(keyId) : null;
  }

  async revoke(keyId: string): Promise<boolean> {
    const rows = await this.db.query(
      `UPDATE issuer_keys
       SET status = 'revoked', revoked_at = now()
       WHERE key_id = $1 AND status <> 'revoked'
       RETURNING key_id`,
      [keyId],
    );
    return rows.length > 0;
  }

  async list(): Promise<IssuerKeyRecord[]> {
    const rows = await this.db.query(`SELECT * FROM issuer_keys ORDER BY created_at DESC LIMIT 500`);
    return rows.map(rowToRecord);
  }
}

function rowToRecord(row: Row): IssuerKeyRecord {
  return {
    key_id: String(row.key_id),
    public_key: String(row.public_key),
    status: row.status as IssuerKeyStatus,
    not_before: toIso(row.not_before),
    not_after: toIso(row.not_after),
    created_at: toIso(row.created_at) ?? new Date(0).toISOString(),
    retired_at: toIso(row.retired_at),
    revoked_at: toIso(row.revoked_at),
  };
}

function toIso(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}

function normalizeOptionalTimestamp(value: string | null, field: string): string | null {
  if (value === null || value === '') return null;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) throw new Error(`${field} must be an ISO-8601 timestamp.`);
  return new Date(parsed).toISOString();
}
