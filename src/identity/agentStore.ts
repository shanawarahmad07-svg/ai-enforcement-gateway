import { createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import type { Agent } from '../types.ts';
import type { Database, Query, Row } from '../db/database.ts';
import type { AgentBootstrap } from '../agents/registry.ts';
import { withTenant } from '../db/tenant.ts';
import {
  constantTimeEqualHex,
  generateToken,
  hashToken,
  hasScope,
  parseToken,
  type TokenPrefix,
} from './tokens.ts';
import { isIpAllowed } from '../security/ip.ts';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const AGENT_SCOPES = new Set(['tools:send_email', 'tools:*']);

export type AgentAuthFailureCode =
  | 'AGENT_CREDENTIAL_INVALID'
  | 'AGENT_DISABLED'
  | 'AGENT_CREDENTIAL_REVOKED'
  | 'AGENT_CREDENTIAL_EXPIRED'
  | 'AGENT_IP_DENIED'
  | 'AGENT_SCOPE_DENIED'
  | 'SIGNED_AUTH_NOT_CONFIGURED';

export type AgentAuthResult =
  | { ok: true; agent: Agent }
  | { ok: false; code: AgentAuthFailureCode; message: string; agent: Agent | null };

export interface SigningCredentialResult {
  ok: true;
  agent: Agent;
  publicKey: KeyObject;
}

export interface IssueCredentialInput {
  scopes?: string[];
  expires_in_seconds?: number | null;
  signing_public_key?: string | null;
  generate_signing_key?: boolean;
}

export interface IssuedCredential {
  credential_id: string;
  token: string;
  signing_public_key: string | null;
  signing_private_key: string | null;
}

export class AgentStore {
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

  /** Seeds bootstrap agents/credentials. Existing rows are never overwritten. */
  async bootstrap(
    entries: AgentBootstrap[],
    options: { defaultExpiresInSeconds?: number } = {},
  ): Promise<void> {
    for (const entry of entries) {
      await this.db.query(
        `INSERT INTO agents (agent_id, org_id, name, active, allowed_ips)
         VALUES ($1,$2,$3,$4,$5::jsonb)
         ON CONFLICT (agent_id) DO NOTHING`,
        [entry.agent_id, entry.org_id, entry.name ?? null, entry.active, JSON.stringify(entry.allowed_ips)],
      );
      for (const credential of entry.credentials) {
        const expiresAt =
          credential.expires_at ??
          (options.defaultExpiresInSeconds === undefined
            ? null
            : new Date(Date.now() + options.defaultExpiresInSeconds * 1000).toISOString());
        await this.db.query(
          `INSERT INTO agent_credentials
             (credential_id, agent_id, key_hash, scopes, signing_public_key, expires_at)
           VALUES ($1,$2,$3,$4::jsonb,$5,$6)
           ON CONFLICT (credential_id) DO NOTHING`,
          [
            credential.credential_id,
            entry.agent_id,
            credential.key_hash,
            JSON.stringify(credential.scopes),
            credential.signing_public_key,
            expiresAt,
          ],
        );
      }
    }
  }

  async authenticateBearer(token: string, remoteIp: string | undefined, now: Date): Promise<AgentAuthResult> {
    const parsed = parseToken('aeg', token);
    if (!parsed) return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is malformed.', null);

    const row = await this.findRow(parsed.credential_id);
    if (!row) return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is not recognized.', null);

    const presented = hashToken(token, this.pepper);
    let matchedPrevious = false;
    if (!constantTimeEqualHex(presented, String(row.key_hash))) {
      if (this.previousPepper === null) {
        return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is not recognized.', null);
      }
      const previous = hashToken(token, this.previousPepper);
      if (!constantTimeEqualHex(previous, String(row.key_hash))) {
        return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is not recognized.', null);
      }
      matchedPrevious = true;
    }

    const result = this.evaluate(row, remoteIp, now, 'bearer');
    if (result.ok) {
      if (matchedPrevious) {
        await this.db
          .query(`UPDATE agent_credentials SET key_hash = $2 WHERE credential_id = $1`, [
            parsed.credential_id,
            presented,
          ])
          .catch(() => undefined);
      }
      await this.markUsed(parsed.credential_id, now);
    }
    return result;
  }

  async getSigningCredential(
    credentialId: string,
    remoteIp: string | undefined,
    now: Date,
  ): Promise<SigningCredentialResult | AgentAuthResult> {
    if (!UUID_RE.test(credentialId)) {
      return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is not recognized.', null);
    }
    const row = await this.findRow(credentialId);
    if (!row) return failure('AGENT_CREDENTIAL_INVALID', 'Agent credential is not recognized.', null);
    if (typeof row.signing_public_key !== 'string' || row.signing_public_key.length === 0) {
      return failure(
        'SIGNED_AUTH_NOT_CONFIGURED',
        'This credential has no request-signing public key configured.',
        this.agentFromRow(row, 'signed'),
      );
    }

    const evaluated = this.evaluate(row, remoteIp, now, 'signed');
    if (!evaluated.ok) return evaluated;

    let publicKey: KeyObject;
    try {
      publicKey = parseEd25519PublicKey(String(row.signing_public_key));
    } catch {
      return failure(
        'AGENT_CREDENTIAL_INVALID',
        'The stored request-signing public key is invalid.',
        evaluated.agent,
      );
    }
    await this.markUsed(credentialId, now);
    return { ok: true, agent: evaluated.agent, publicKey };
  }

  /**
   * Re-check used immediately before a side effect. Returns false if the
   * credential was revoked, expired or the agent was disabled in the meantime.
   */
  async isCredentialActive(credentialId: string, now: Date = new Date()): Promise<boolean> {
    if (!UUID_RE.test(credentialId)) return false;
    const rows = await this.db.query(
      `SELECT c.revoked_at, c.expires_at, a.active
       FROM agent_credentials c
       JOIN agents a ON a.agent_id = c.agent_id
       WHERE c.credential_id = $1`,
      [credentialId],
    );
    const row = rows[0];
    if (!row) return false;
    if (!Boolean(row.active)) return false;
    if (row.revoked_at !== null && row.revoked_at !== undefined) return false;
    if (row.expires_at !== null && row.expires_at !== undefined) {
      if (Date.parse(String(row.expires_at)) <= now.getTime()) return false;
    }
    return true;
  }

  async createAgent(input: {
    agent_id: string;
    org_id: string;
    name?: string;
    allowed_ips?: string[];
  }): Promise<{ agent_id: string; org_id: string }> {
    if (!ID_RE.test(input.agent_id) || !ID_RE.test(input.org_id)) {
      throw new Error('agent_id and org_id must be 1-128 characters of [A-Za-z0-9._:-].');
    }
    const rows = await this.db.query(
      `INSERT INTO agents (agent_id, org_id, name, active, allowed_ips)
       VALUES ($1,$2,$3,true,$4::jsonb)
       ON CONFLICT (agent_id) DO NOTHING
       RETURNING agent_id`,
      [input.agent_id, input.org_id, input.name ?? null, JSON.stringify(input.allowed_ips ?? [])],
    );
    if (rows.length === 0) throw new Error('AGENT_ALREADY_EXISTS');
    return { agent_id: input.agent_id, org_id: input.org_id };
  }

  async issueCredential(agentId: string, input: IssueCredentialInput = {}): Promise<IssuedCredential> {
    if (!ID_RE.test(agentId)) throw new Error('Invalid agent_id.');
    const agent = await this.db.query(`SELECT agent_id FROM agents WHERE agent_id = $1`, [agentId]);
    if (agent.length === 0) throw new Error('AGENT_NOT_FOUND');

    const scopes = input.scopes ?? ['tools:send_email'];
    if (scopes.length === 0) throw new Error('At least one scope is required.');
    for (const scope of scopes) {
      if (!AGENT_SCOPES.has(scope)) throw new Error(`Unsupported agent scope: ${scope}`);
    }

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

    let signingPublicKey: string | null = null;
    let signingPrivateKey: string | null = null;
    if (input.generate_signing_key) {
      const pair = generateKeyPairSync('ed25519');
      signingPublicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      signingPrivateKey = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    } else if (input.signing_public_key !== undefined && input.signing_public_key !== null) {
      const parsed = parseEd25519PublicKey(input.signing_public_key);
      signingPublicKey = parsed.export({ type: 'spki', format: 'der' }).toString('base64');
    }

    const { credential_id, token } = generateToken('aeg');
    const keyHash = hashToken(token, this.pepper);
    await this.db.query(
      `INSERT INTO agent_credentials
         (credential_id, agent_id, key_hash, scopes, signing_public_key, expires_at)
       VALUES ($1,$2,$3,$4::jsonb,$5,$6)`,
      [credential_id, agentId, keyHash, JSON.stringify(scopes), signingPublicKey, expiresAt],
    );
    return {
      credential_id,
      token,
      signing_public_key: signingPublicKey,
      signing_private_key: signingPrivateKey,
    };
  }

  async revokeCredential(agentId: string, credentialId: string): Promise<boolean> {
    const rows = await this.db.query(
      `UPDATE agent_credentials
       SET revoked_at = now()
       WHERE credential_id = $1 AND agent_id = $2 AND revoked_at IS NULL
       RETURNING credential_id`,
      [credentialId, agentId],
    );
    return rows.length > 0;
  }

  async disableAgent(agentId: string): Promise<boolean> {
    const rows = await this.db.query(
      `UPDATE agents SET active = false, disabled_at = now()
       WHERE agent_id = $1 AND active = true
       RETURNING agent_id`,
      [agentId],
    );
    return rows.length > 0;
  }

  async getAgent(agentId: string): Promise<{ agent_id: string; org_id: string; active: boolean } | null> {
    if (!ID_RE.test(agentId)) return null;
    const rows = await this.db.query(`SELECT agent_id, org_id, active FROM agents WHERE agent_id = $1`, [agentId]);
    const row = rows[0];
    if (!row) return null;
    return { agent_id: String(row.agent_id), org_id: String(row.org_id), active: Boolean(row.active) };
  }

  async listAgents(orgId: string | null, limit: number): Promise<Array<Record<string, unknown>>> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    const load = async (query: Query): Promise<Row[]> =>
      orgId
        ? query(
            `SELECT agent_id, org_id, name, active, allowed_ips, created_at, disabled_at
             FROM agents WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
            [orgId, safeLimit],
          )
        : query(
            `SELECT agent_id, org_id, name, active, allowed_ips, created_at, disabled_at
             FROM agents ORDER BY created_at DESC LIMIT $1`,
            [safeLimit],
          );
    const rows = orgId ? await withTenant(this.db, orgId, load) : await load(this.db.query);
    return rows.map((row) => ({
      agent_id: row.agent_id,
      org_id: row.org_id,
      name: row.name,
      active: row.active,
      allowed_ips: parseJson(row.allowed_ips),
      created_at: toIso(row.created_at),
      disabled_at: row.disabled_at === null ? null : toIso(row.disabled_at),
    }));
  }

  async listCredentials(agentId: string): Promise<Array<Record<string, unknown>>> {
    const rows = await this.db.query(
      `SELECT credential_id, agent_id, scopes, signing_public_key IS NOT NULL AS request_signing,
              expires_at, revoked_at, created_at, last_used_at
       FROM agent_credentials WHERE agent_id = $1 ORDER BY created_at DESC`,
      [agentId],
    );
    return rows.map((row) => ({
      credential_id: row.credential_id,
      agent_id: row.agent_id,
      scopes: parseJson(row.scopes),
      request_signing: Boolean(row.request_signing),
      expires_at: row.expires_at === null ? null : toIso(row.expires_at),
      revoked_at: row.revoked_at === null ? null : toIso(row.revoked_at),
      created_at: toIso(row.created_at),
      last_used_at: row.last_used_at === null ? null : toIso(row.last_used_at),
    }));
  }

  private async findRow(credentialId: string): Promise<Row | null> {
    const rows = await this.db.query(
      `SELECT c.credential_id, c.key_hash, c.scopes, c.signing_public_key, c.expires_at, c.revoked_at,
              a.agent_id, a.org_id, a.name, a.active, a.allowed_ips
       FROM agent_credentials c
       JOIN agents a ON a.agent_id = c.agent_id
       WHERE c.credential_id = $1`,
      [credentialId],
    );
    return rows[0] ?? null;
  }

  private evaluate(
    row: Row,
    remoteIp: string | undefined,
    now: Date,
    authMethod: Agent['auth_method'],
  ): AgentAuthResult {
    const agent = this.agentFromRow(row, authMethod);
    if (!Boolean(row.active)) return failure('AGENT_DISABLED', 'Agent is disabled.', agent);
    if (row.revoked_at !== null && row.revoked_at !== undefined) {
      return failure('AGENT_CREDENTIAL_REVOKED', 'Agent credential has been revoked.', agent);
    }
    if (row.expires_at !== null && row.expires_at !== undefined) {
      if (Date.parse(String(row.expires_at)) <= now.getTime()) {
        return failure('AGENT_CREDENTIAL_EXPIRED', 'Agent credential has expired.', agent);
      }
    }
    const allowed = parseJson(row.allowed_ips);
    if (Array.isArray(allowed) && !isIpAllowed(remoteIp, allowed as string[])) {
      return failure('AGENT_IP_DENIED', 'Request source address is not allowed for this agent.', agent);
    }
    if (!hasScope(agent.scopes, 'tools:send_email') && !agent.scopes.includes('tools:*')) {
      return failure('AGENT_SCOPE_DENIED', 'Agent credential is not scoped for send_email.', agent);
    }
    return { ok: true, agent };
  }

  private agentFromRow(row: Row, authMethod: Agent['auth_method']): Agent {
    const agent: Agent = {
      agent_id: String(row.agent_id),
      org_id: String(row.org_id),
      active: Boolean(row.active),
      credential_id: String(row.credential_id),
      scopes: stringArray(parseJson(row.scopes)),
      allowed_ips: stringArray(parseJson(row.allowed_ips)),
      auth_method: authMethod,
    };
    if (typeof row.name === 'string' && row.name.length > 0) agent.name = row.name;
    return agent;
  }

  private async markUsed(credentialId: string, now: Date): Promise<void> {
    await this.db
      .query(`UPDATE agent_credentials SET last_used_at = $2 WHERE credential_id = $1`, [credentialId, now.toISOString()])
      .catch(() => undefined);
  }
}

function failure(code: AgentAuthFailureCode, message: string, agent: Agent | null): AgentAuthResult {
  return { ok: false, code, message, agent };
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

export function parseEd25519PublicKey(material: string): KeyObject {
  const key = material.includes('BEGIN PUBLIC KEY')
    ? createPublicKey(material)
    : createPublicKey({ key: Buffer.from(material, 'base64'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Request-signing key must be Ed25519.');
  return key;
}

export type AgentTokenPrefix = TokenPrefix;
