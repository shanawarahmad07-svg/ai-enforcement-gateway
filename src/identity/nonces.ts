import type { Database } from '../db/database.ts';

const NONCE_RE = /^[A-Za-z0-9._:-]{16,128}$/;
export const NONCE_TTL_MS = 10 * 60 * 1000;

export class NonceStore {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  /**
   * Atomically consumes a nonce. Returns false when the nonce was already used
   * by this credential inside the replay window.
   */
  async consume(credentialId: string, nonce: string, now: Date): Promise<boolean> {
    if (!NONCE_RE.test(nonce)) return false;
    const expiresAt = new Date(now.getTime() + NONCE_TTL_MS).toISOString();
    // Opportunistic cleanup keeps the table bounded without a separate job.
    await this.db
      .query(`DELETE FROM request_nonces WHERE expires_at < $1`, [now.toISOString()])
      .catch(() => undefined);
    const rows = await this.db.query(
      `INSERT INTO request_nonces (credential_id, nonce, expires_at)
       VALUES ($1,$2,$3)
       ON CONFLICT (credential_id, nonce) DO NOTHING
       RETURNING nonce`,
      [credentialId, nonce, expiresAt],
    );
    return rows.length > 0;
  }
}
