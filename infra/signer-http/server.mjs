// HTTP signer for the issuer's `ISSUER_SIGNER_URL` contract.
//
//   POST <url>   Authorization: Bearer <SIGNER_TOKEN>
//   {"payload": {...}}  ->  {"signature": "<base64url 64-byte Ed25519 sig>"}
//
// The issuer (src/issuer/service.ts, HttpPermissionSigner) posts the validated
// permission payload and accepts only an 86-character base64url signature. This
// service is what stands in for an HSM/KMS broker: the issuer process never
// holds key material.
//
// Two backends:
//   file    the Ed25519 private key is read from SIGNER_KEY_PATH (default)
//   pkcs11  the key lives in a PKCS#11 token (SoftHSM2, HSM, YubiHSM)
//
// The signature is over the repo's own canonicalJson(payload), imported rather
// than reimplemented, so the signer cannot drift from the verifier.
//
// Status: the `file` backend is exercised by scripts/validate-infra.ts. The
// `pkcs11` backend is implemented but NOT VALIDATED in this environment
// (no PKCS#11 module or token was available); treat it as unproven until it
// signs against a real token. It never silently falls back to a software key.

import { createHash, createPrivateKey, sign, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import process from 'node:process';

import { canonicalJson } from '../../src/util/canonical.ts';

const PORT = numberFromEnv('SIGNER_PORT', 4400);
const HOST = process.env.SIGNER_HOST ?? '127.0.0.1';
const TOKEN = process.env.SIGNER_TOKEN ?? '';
const KEY_PATH = process.env.SIGNER_KEY_PATH ?? '';
const PKCS11_MODULE = process.env.SIGNER_PKCS11_MODULE ?? '';
const PKCS11_PIN = process.env.SIGNER_PKCS11_PIN ?? '';
const PKCS11_KEY_LABEL = process.env.SIGNER_PKCS11_KEY_LABEL ?? 'aeg-issuer';
const MAX_BODY_BYTES = 64 * 1024;
const CKM_EDDSA = 0x00001057; // not exported by older pkcs11js builds

if (TOKEN.length < 16) {
  console.error('SIGNER_TOKEN must be at least 16 characters. Refusing to start.');
  process.exit(1);
}
if (PKCS11_MODULE === '' && KEY_PATH === '') {
  console.error('Set SIGNER_KEY_PATH (file backend) or SIGNER_PKCS11_MODULE (pkcs11 backend).');
  process.exit(1);
}

const backend = PKCS11_MODULE === '' ? 'file' : 'pkcs11';
const tokenDigest = createHash('sha256').update(TOKEN, 'utf8').digest();
let privateKey = null;
let pkcs11 = null;
let session = null;
let keyHandle = null;

if (backend === 'file') {
  privateKey = createPrivateKey(readFileSync(KEY_PATH, 'utf8'));
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    console.error('SIGNER_KEY_PATH must contain an Ed25519 private key.');
    process.exit(1);
  }
} else {
  await initPkcs11();
}

async function initPkcs11() {
  if (PKCS11_PIN === '') {
    console.error('SIGNER_PKCS11_PIN is required for the pkcs11 backend.');
    process.exit(1);
  }
  let module;
  try {
    module = await import('pkcs11js');
  } catch {
    console.error(
      'The pkcs11 backend needs the optional `pkcs11js` module. ' +
        'Install it in infra/signer-http (npm i --no-save pkcs11js). Refusing to start.',
    );
    process.exit(1);
  }
  const PKCS11 = module.default ?? module;
  pkcs11 = new PKCS11();
  pkcs11.load(PKCS11_MODULE);
  pkcs11.C_Initialize();
  const slots = pkcs11.C_GetSlotList(true);
  if (slots.length === 0) {
    console.error('No PKCS#11 token present. Refusing to start.');
    process.exit(1);
  }
  session = pkcs11.C_OpenSession(slots[0], PKCS11.CKF_SERIAL_SESSION | PKCS11.CKF_RW_SESSION);
  pkcs11.C_Login(session, PKCS11.CKU_USER, PKCS11_PIN);
  pkcs11.C_FindObjectsInit(session, [
    { type: PKCS11.CKA_CLASS, value: PKCS11.CKO_PRIVATE_KEY },
    { type: PKCS11.CKA_LABEL, value: Buffer.from(PKCS11_KEY_LABEL, 'utf8') },
  ]);
  const found = pkcs11.C_FindObjects(session, 1);
  pkcs11.C_FindObjectsFinal(session);
  if (found.length === 0) {
    console.error(`No private key labelled ${PKCS11_KEY_LABEL} in the token. Refusing to start.`);
    process.exit(1);
  }
  keyHandle = found[0];
}

function signPayload(payload) {
  const message = Buffer.from(canonicalJson(payload), 'utf8');
  if (backend === 'file') {
    return sign(null, message, privateKey).toString('base64url');
  }
  pkcs11.C_SignInit(session, { mechanism: CKM_EDDSA }, keyHandle);
  const signature = pkcs11.C_Sign(session, message, Buffer.alloc(64));
  return Buffer.from(signature).toString('base64url');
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

const server = createServer(async (req, res) => {
  const reply = (status, body) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  };

  if (req.method === 'GET' && req.url === '/healthz') {
    reply(200, { ok: true, backend, hsm_validated: false });
    return;
  }
  if (req.method !== 'POST') {
    res.writeHead(405, { allow: 'POST' });
    res.end();
    return;
  }
  const header = req.headers.authorization;
  const presented =
    typeof header === 'string' && header.startsWith('Bearer ')
      ? createHash('sha256').update(header.slice(7), 'utf8').digest()
      : null;
  if (presented === null || !timingSafeEqual(presented, tokenDigest)) {
    reply(401, { error: 'UNAUTHORIZED' });
    return;
  }

  let body;
  try {
    body = JSON.parse(await readBody(req));
  } catch (error) {
    reply(error instanceof Error && error.message === 'BODY_TOO_LARGE' ? 413 : 400, { error: 'INVALID_REQUEST' });
    return;
  }
  const payload = body?.payload;
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    reply(400, { error: 'INVALID_PAYLOAD' });
    return;
  }

  try {
    const signature = signPayload(payload);
    if (signature.length !== 86) {
      reply(500, { error: 'BAD_SIGNATURE_LENGTH' });
      return;
    }
    reply(200, { signature });
  } catch {
    reply(500, { error: 'SIGN_FAILED' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`signer-http listening on http://${HOST}:${PORT} backend=${backend}`);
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
