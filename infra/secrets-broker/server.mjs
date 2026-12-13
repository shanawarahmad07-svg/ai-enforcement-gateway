// Secrets broker for the gateway's `SECRETS_PROVIDER=http` contract.
//
//   GET /v1/secrets/<NAME>   Authorization: Bearer <BROKER_TOKEN>
//   -> 200 text/plain (secret value) | 401 | 404 (absent) | 502 (backend)
//
// The gateway's HttpSecretsProvider (src/security/secrets.ts) is the only
// client. This broker exists because Vault and Infisical speak their own APIs;
// the gateway speaks exactly one: a bearer-authenticated GET returning the
// value as text. Keeping the adapter here means the gateway's contract stays
// small and is validated against a real secrets manager, not a mock.
//
// Backends (BROKER_BACKEND):
//   file      read one secret per file from SECRETS_DIR (no external service)
//   vault     HashiCorp Vault KV v2
//   infisical Infisical raw-secrets API
//
// Values are never logged. Errors return a code, not the secret or the
// backend's response body.

import { createHash, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import process from 'node:process';

const PORT = numberFromEnv('BROKER_PORT', 4300);
const HOST = process.env.BROKER_HOST ?? '127.0.0.1';
const TOKEN = process.env.BROKER_TOKEN ?? '';
const BACKEND = (process.env.BROKER_BACKEND ?? 'file').toLowerCase();
const SECRETS_DIR = process.env.SECRETS_DIR ?? '/opt/aeg/secrets';
const ALLOWED = new Set(
  (process.env.BROKER_ALLOWED ?? '')
    .split(',')
    .map((name) => name.trim())
    .filter((name) => name !== ''),
);
const NAME_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const TIMEOUT_MS = 5_000;

if (TOKEN.length < 16) {
  console.error('BROKER_TOKEN must be at least 16 characters. Refusing to start.');
  process.exit(1);
}
if (!['file', 'vault', 'infisical'].includes(BACKEND)) {
  console.error('BROKER_BACKEND must be file, vault or infisical. Refusing to start.');
  process.exit(1);
}

const tokenDigest = createHash('sha256').update(TOKEN, 'utf8').digest();

function authorized(header) {
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return false;
  const presented = createHash('sha256').update(header.slice(7), 'utf8').digest();
  return timingSafeEqual(presented, tokenDigest);
}

async function getSecret(name) {
  if (BACKEND === 'file') return readFileSecret(name);
  if (BACKEND === 'vault') return readVault(name);
  return readInfisical(name);
}

async function readFileSecret(name) {
  // Match the gateway's FileSecretsProvider candidate order.
  for (const candidate of [name, `${name}.txt`, name.toLowerCase()]) {
    try {
      const raw = await readFile(join(SECRETS_DIR, candidate), 'utf8');
      const trimmed = raw.replace(/\r?\n$/, '');
      if (trimmed.length > 0) return trimmed;
    } catch (error) {
      if (error.code !== 'ENOENT') throw new Error('SECRETS_DIR_UNREADABLE');
    }
  }
  return undefined;
}

async function readVault(name) {
  const addr = (process.env.VAULT_ADDR ?? '').replace(/\/+$/, '');
  const vaultToken = process.env.VAULT_TOKEN ?? '';
  const mount = process.env.VAULT_KV_MOUNT ?? 'secret';
  const path = process.env.VAULT_PATH ?? 'aeg';
  if (!addr || !vaultToken) throw new Error('VAULT_NOT_CONFIGURED');
  const url = `${addr}/v1/${encodeURIComponent(mount)}/data/${path}/${encodeURIComponent(name)}`;
  const response = await fetch(url, {
    headers: { 'x-vault-token': vaultToken, accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.status === 404) return undefined;
  if (!response.ok) throw new Error(`VAULT_HTTP_${response.status}`);
  const body = await response.json();
  const value = body?.data?.data?.value;
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

async function readInfisical(name) {
  const base = (process.env.INFISICAL_URL ?? '').replace(/\/+$/, '');
  const token = process.env.INFISICAL_TOKEN ?? '';
  const workspace = process.env.INFISICAL_PROJECT_ID ?? '';
  const environment = process.env.INFISICAL_ENV ?? 'prod';
  if (!base || !token || !workspace) throw new Error('INFISICAL_NOT_CONFIGURED');
  const query = new URLSearchParams({ workspaceId: workspace, environment });
  const response = await fetch(`${base}/api/v3/secrets/raw/${encodeURIComponent(name)}?${query}`, {
    headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (response.status === 404) return undefined;
  if (!response.ok) throw new Error(`INFISICAL_HTTP_${response.status}`);
  const body = await response.json();
  const value = body?.secret?.secretValue;
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

const server = createServer(async (req, res) => {
  const send = (status, body) => {
    res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    res.end(body);
  };

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.writeHead(405, { allow: 'GET, HEAD' });
    res.end('Method Not Allowed');
    return;
  }
  if (req.url === '/healthz') {
    send(200, 'ok');
    return;
  }
  if (!authorized(req.headers.authorization)) {
    send(401, 'UNAUTHORIZED');
    return;
  }

  const url = new URL(req.url ?? '/', `http://${HOST}:${PORT}`);
  const match = /^\/v1\/secrets\/([^/]+)$/.exec(url.pathname);
  if (!match) {
    send(404, 'NOT_FOUND');
    return;
  }
  const name = decodeURIComponent(match[1] ?? '');
  if (!NAME_RE.test(name) || name.startsWith('.') || name.includes('..')) {
    send(400, 'INVALID_SECRET_NAME');
    return;
  }
  // Optional least-privilege allowlist: the gateway needs four secrets, not the
  // PostgreSQL and SoftHSM credentials that live beside them. Unknown names are
  // reported as absent so the broker does not become a name oracle.
  if (ALLOWED.size > 0 && !ALLOWED.has(name)) {
    send(404, 'SECRET_NOT_FOUND');
    return;
  }

  try {
    const value = await getSecret(name);
    if (value === undefined) {
      send(404, 'SECRET_NOT_FOUND');
      return;
    }
    send(200, `${value}\n`);
  } catch (error) {
    const code = error instanceof Error ? error.message : 'BACKEND_ERROR';
    console.error(`secrets-broker backend failure: ${code}`);
    send(502, 'BACKEND_ERROR');
  }
});

server.listen(PORT, HOST, () => {
  console.log(`secrets-broker listening on http://${HOST}:${PORT} backend=${BACKEND}`);
});

function numberFromEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    console.error(`${name} must be a positive integer.`);
    process.exit(1);
  }
  return value;
}
