import { existsSync } from 'node:fs';
import type { Agent } from '../types.ts';
import { readJsonFile } from '../config.ts';

const HASH_RE = /^[a-f0-9]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export interface AgentCredentialBootstrap {
  credential_id: string;
  key_hash: string;
  scopes: string[];
  signing_public_key: string | null;
  expires_at: string | null;
}

export interface AgentBootstrap {
  agent_id: string;
  org_id: string;
  name?: string;
  active: boolean;
  allowed_ips: string[];
  credentials: AgentCredentialBootstrap[];
}

/**
 * Loads bootstrap agents from server-side configuration. Bootstrap entries are
 * seeded once into PostgreSQL; credential lifecycle changes made through the
 * admin API are not reverted by a restart.
 *
 * The legacy `api_key_sha256` field is rejected so an old registry cannot
 * silently keep a non-expiring, unscoped credential alive.
 */
export function loadAgentBootstrap(path: string): AgentBootstrap[] {
  // A missing registry is valid: agents can be created through the admin API.
  // Tests and the demo deliberately start with an empty bootstrap set.
  if (!existsSync(path)) return [];
  const raw = readJsonFile(path);
  if (!Array.isArray(raw)) throw new Error(`${path}: expected an array of agents.`);

  const agents: AgentBootstrap[] = [];
  const ids = new Set<string>();
  const credentialIds = new Set<string>();
  const hashes = new Set<string>();

  for (const [index, entry] of raw.entries()) {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      throw new Error(`${path}: agent #${index} must be an object.`);
    }
    const value = entry as Record<string, unknown>;
    if ('api_key_sha256' in value) {
      throw new Error(
        `${path}: agent #${index} uses the legacy api_key_sha256 format. ` +
          'Migrate it to a scoped credential with scripts/credential.ts.',
      );
    }

    const agentId = requiredString(value.agent_id, `agent #${index} agent_id`);
    const orgId = requiredString(value.org_id, `agent #${index} org_id`);
    if (!ID_RE.test(agentId) || !ID_RE.test(orgId)) {
      throw new Error(`${path}: agent ${agentId} has an invalid agent_id or org_id.`);
    }
    if (typeof value.active !== 'boolean') throw new Error(`${path}: agent ${agentId} active must be boolean.`);
    if (ids.has(agentId)) throw new Error(`${path}: duplicate agent_id ${agentId}.`);
    ids.add(agentId);

    const allowedIps = optionalStringArray(value.allowed_ips, `${path}: agent ${agentId} allowed_ips`);
    if (!Array.isArray(value.credentials) || value.credentials.length === 0) {
      throw new Error(`${path}: agent ${agentId} must have at least one credential.`);
    }

    const credentials: AgentCredentialBootstrap[] = [];
    for (const [credentialIndex, credentialValue] of value.credentials.entries()) {
      if (typeof credentialValue !== 'object' || credentialValue === null || Array.isArray(credentialValue)) {
        throw new Error(`${path}: agent ${agentId} credential #${credentialIndex} must be an object.`);
      }
      const credential = credentialValue as Record<string, unknown>;
      const credentialId = requiredString(
        credential.credential_id,
        `${path}: agent ${agentId} credential #${credentialIndex} credential_id`,
      );
      if (!UUID_RE.test(credentialId)) {
        throw new Error(`${path}: agent ${agentId} credential #${credentialIndex} credential_id must be a UUID.`);
      }
      const keyHash = requiredString(
        credential.key_hash,
        `${path}: agent ${agentId} credential #${credentialIndex} key_hash`,
      );
      if (!HASH_RE.test(keyHash)) {
        throw new Error(`${path}: agent ${agentId} credential #${credentialIndex} key_hash must be 64 lowercase hex chars.`);
      }
      if (!Array.isArray(credential.scopes) || credential.scopes.length === 0) {
        throw new Error(`${path}: agent ${agentId} credential #${credentialIndex} scopes must be a non-empty array.`);
      }
      const scopes = credential.scopes.map((scope) => {
        if (typeof scope !== 'string' || !/^[a-z][a-z0-9_:*.-]{0,127}$/.test(scope)) {
          throw new Error(`${path}: agent ${agentId} credential #${credentialIndex} has an invalid scope.`);
        }
        return scope;
      });
      const signingPublicKey =
        credential.signing_public_key === undefined || credential.signing_public_key === null
          ? null
          : requiredString(
              credential.signing_public_key,
              `${path}: agent ${agentId} credential #${credentialIndex} signing_public_key`,
            );
      const expiresAt =
        credential.expires_at === undefined || credential.expires_at === null
          ? null
          : requiredTimestamp(
              credential.expires_at,
              `${path}: agent ${agentId} credential #${credentialIndex} expires_at`,
            );

      if (credentialIds.has(credentialId)) throw new Error(`${path}: duplicate credential_id ${credentialId}.`);
      if (hashes.has(keyHash)) throw new Error(`${path}: duplicate credential hash.`);
      credentialIds.add(credentialId);
      hashes.add(keyHash);
      credentials.push({
        credential_id: credentialId,
        key_hash: keyHash,
        scopes,
        signing_public_key: signingPublicKey,
        expires_at: expiresAt,
      });
    }

    const agent: AgentBootstrap = {
      agent_id: agentId,
      org_id: orgId,
      active: value.active,
      allowed_ips: allowedIps,
      credentials,
    };
    if (typeof value.name === 'string' && value.name.length > 0) agent.name = value.name;
    agents.push(agent);
  }
  return agents;
}

function requiredString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length === 0) throw new Error(`${field} must be a non-empty string.`);
  return value;
}

function requiredTimestamp(value: unknown, field: string): string {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new Error(`${field} must be an ISO-8601 timestamp.`);
  }
  return new Date(value).toISOString();
}

function optionalStringArray(value: unknown, field: string): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
    throw new Error(`${field} must be an array of strings.`);
  }
  return value as string[];
}

export type BootstrapAgentRow = Agent;
