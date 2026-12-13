// Audit-export receiver for the gateway's `AUDIT_EXPORT_URL` contract.
//
//   POST /ingest
//   x-aeg-org-id, x-aeg-signature (HMAC-SHA256 hex), x-aeg-timestamp, x-aeg-nonce
//   {"schema":"aeg-audit-export-v1","org_id",...}
//   -> 200 {"ok":true,"events":N,"checkpoint":{...}}
//
// The verification imports src/audit/export.ts directly, so the receiver
// implements exactly the documented contract instead of a lookalike: the HMAC
// is over canonicalJson(payload), a stale batch is rejected, and a replayed
// nonce is rejected. Accepted events are appended to an append-only NDJSON
// spool, one file per organization per UTC day.
//
// The spool is durable-but-local. It is NOT WORM storage: the tamper-evident
// copy is the object-lock bucket this directory is synced to
// (infra/r2-sync.sh). Do not describe the spool alone as immutable.

import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import process from 'node:process';

import { auditExportIsFresh, verifyAuditExportSignature } from '../../src/audit/export.ts';

const PORT = numberFromEnv('RECEIVER_PORT', 4500);
const HOST = process.env.RECEIVER_HOST ?? '127.0.0.1';
const SECRET = process.env.AUDIT_EXPORT_SECRET ?? '';
const STORE_DIR = process.env.AUDIT_STORE_DIR ?? '/opt/aeg/audit-inbox';
const MAX_BODY_BYTES = 8 * 1024 * 1024;
const FRESHNESS_SECONDS = 300;
const ORG_RE = /^[A-Za-z0-9._:-]{1,128}$/;

if (SECRET.length < 32) {
  console.error('AUDIT_EXPORT_SECRET must be at least 32 characters. Refusing to start.');
  process.exit(1);
}
mkdirSync(STORE_DIR, { recursive: true });
const NONCE_FILE = join(STORE_DIR, '.nonces.json');
const seen = loadNonces();

const server = createServer(async (req, res) => {
  const reply = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  };

  if (req.method === 'GET' && req.url === '/healthz') {
    reply(200, { ok: true, nonces: seen.size });
    return;
  }
  if (req.method !== 'POST') {
    res.writeHead(405, { allow: 'POST' });
    res.end();
    return;
  }
  if (req.url !== '/ingest') {
    reply(404, { error: 'NOT_FOUND' });
    return;
  }

  let raw;
  try {
    raw = await readBody(req);
  } catch (error) {
    reply(error instanceof Error && error.message === 'BODY_TOO_LARGE' ? 413 : 400, { error: 'INVALID_BODY' });
    return;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    reply(400, { error: 'INVALID_JSON' });
    return;
  }
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    reply(400, { error: 'INVALID_BODY' });
    return;
  }
  if (payload.schema !== 'aeg-audit-export-v1') {
    reply(400, { error: 'UNSUPPORTED_SCHEMA' });
    return;
  }
  const orgId = payload.org_id;
  if (typeof orgId !== 'string' || !ORG_RE.test(orgId) || orgId === '.' || orgId === '..' || orgId.includes('..')) {
    reply(400, { error: 'INVALID_ORG' });
    return;
  }
  if (req.headers['x-aeg-org-id'] !== orgId) {
    reply(400, { error: 'ORG_HEADER_MISMATCH' });
    return;
  }
  if (!Array.isArray(payload.events) || payload.events.length === 0) {
    reply(400, { error: 'EMPTY_BATCH' });
    return;
  }

  const signature = headerValue(req.headers['x-aeg-signature']);
  if (signature === undefined || !verifyAuditExportSignature(payload, signature, SECRET)) {
    reply(401, { error: 'BAD_SIGNATURE' });
    return;
  }
  if (!auditExportIsFresh(payload, FRESHNESS_SECONDS)) {
    reply(401, { error: 'STALE_BATCH' });
    return;
  }

  const nonce = payload.nonce;
  if (typeof nonce !== 'string' || nonce.length < 16) {
    reply(400, { error: 'INVALID_NONCE' });
    return;
  }
  pruneNonces();
  const nonceKey = `${orgId}:${nonce}`;
  if (seen.has(nonceKey)) {
    reply(409, { error: 'REPLAYED_BATCH' });
    return;
  }

  try {
    const day = new Date().toISOString().slice(0, 10);
    const dir = join(STORE_DIR, orgId);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    appendFileSync(join(dir, `${day}.ndjson`), `${JSON.stringify(payload)}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {
    reply(500, { error: 'STORE_FAILED' });
    return;
  }

  seen.set(nonceKey, Date.now() + FRESHNESS_SECONDS * 1000);
  persistNonces();
  reply(200, { ok: true, events: payload.events.length, checkpoint: payload.checkpoint ?? null });
});

server.listen(PORT, HOST, () => {
  console.log(`audit-receiver listening on http://${HOST}:${PORT} store=${STORE_DIR}`);
});

function loadNonces() {
  const map = new Map();
  if (!existsSync(NONCE_FILE)) return map;
  try {
    const parsed = JSON.parse(readFileSync(NONCE_FILE, 'utf8'));
    for (const [key, expiresAt] of Object.entries(parsed)) {
      if (typeof expiresAt === 'number' && expiresAt > Date.now()) map.set(key, expiresAt);
    }
  } catch {
    console.error('nonce store unreadable; starting empty');
  }
  return map;
}

function persistNonces() {
  const object = Object.fromEntries(seen);
  const tmp = `${NONCE_FILE}.tmp`;
  writeFileSync(tmp, JSON.stringify(object), { encoding: 'utf8', mode: 0o600 });
  renameSync(tmp, NONCE_FILE);
}

function pruneNonces() {
  const now = Date.now();
  for (const [key, expiresAt] of seen) {
    if (expiresAt <= now) seen.delete(key);
  }
}

function headerValue(value) {
  return Array.isArray(value) ? value[0] : value;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('BODY_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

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
