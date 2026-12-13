-- Phase 3: credential and identity security.
--
-- Issuer public keys are stored with lifecycle metadata so rotation does not
-- invalidate permissions signed by a retired key before they expire. Agent
-- and administrator credentials are stored only as peppered hashes.

CREATE TABLE IF NOT EXISTS issuer_keys (
  key_id       text PRIMARY KEY,
  public_key   text NOT NULL,
  status       text NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
  not_before   timestamptz,
  not_after    timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  retired_at   timestamptz,
  revoked_at   timestamptz,
  CHECK (not_after IS NULL OR not_before IS NULL OR not_after > not_before)
);

CREATE INDEX IF NOT EXISTS issuer_keys_status_idx ON issuer_keys (status, created_at DESC);

CREATE TABLE IF NOT EXISTS agents (
  agent_id     text PRIMARY KEY,
  org_id       text NOT NULL,
  name         text,
  active       boolean NOT NULL DEFAULT true,
  allowed_ips  jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  disabled_at  timestamptz
);

CREATE INDEX IF NOT EXISTS agents_org_idx ON agents (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_credentials (
  credential_id       uuid PRIMARY KEY,
  agent_id            text NOT NULL REFERENCES agents(agent_id) ON DELETE CASCADE,
  key_hash            char(64) NOT NULL UNIQUE,
  scopes              jsonb NOT NULL,
  signing_public_key  text,
  expires_at          timestamptz,
  revoked_at          timestamptz,
  created_at          timestamptz NOT NULL DEFAULT now(),
  last_used_at        timestamptz
);

CREATE INDEX IF NOT EXISTS agent_credentials_agent_idx ON agent_credentials (agent_id, created_at DESC);

CREATE TABLE IF NOT EXISTS admin_credentials (
  credential_id  uuid PRIMARY KEY,
  admin_id       text NOT NULL,
  name           text,
  key_hash       char(64) NOT NULL UNIQUE,
  scopes         jsonb NOT NULL,
  expires_at     timestamptz,
  revoked_at     timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_used_at   timestamptz
);

CREATE INDEX IF NOT EXISTS admin_credentials_admin_idx ON admin_credentials (admin_id, created_at DESC);

CREATE TABLE IF NOT EXISTS request_nonces (
  credential_id  uuid NOT NULL,
  nonce          text NOT NULL,
  expires_at     timestamptz NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (credential_id, nonce)
);

CREATE INDEX IF NOT EXISTS request_nonces_expiry_idx ON request_nonces (expires_at);
