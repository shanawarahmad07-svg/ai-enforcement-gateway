import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { loadIssuerSecrets } from './security/secrets.ts';
import { HttpPermissionSigner, IssuerService } from './issuer/service.ts';
import { MemoryRateLimiter } from './security/rateLimit.ts';
import { extractBearer } from './auth/agentAuth.ts';
import { safeEqual } from './util/hash.ts';
import { applySecurityHeaders, HttpError, readJsonBody, sendJson } from './util/http.ts';
import { loadLocalEnv } from './util/loadEnv.ts';

loadLocalEnv();

const MAX_BODY_BYTES = 32 * 1024;

async function main(): Promise<void> {
  const secrets = await loadIssuerSecrets();

  let privateKeyPem: string | undefined;
  let signer: HttpPermissionSigner | undefined;
  if (secrets.signerUrl !== null && secrets.signerToken !== null) {
    signer = new HttpPermissionSigner(secrets.signerUrl, secrets.signerToken);
  } else {
    privateKeyPem = secrets.privateKeyPem ?? undefined;
    if (privateKeyPem === undefined) {
      const path = process.env.ISSUER_PRIVATE_KEY_PATH;
      if (!path) {
        throw new Error('ISSUER_PRIVATE_KEY, ISSUER_SIGNER_URL or ISSUER_PRIVATE_KEY_PATH is required. Refusing to start.');
      }
      privateKeyPem = await readFile(path, 'utf8');
      if (process.platform !== 'win32') {
        const info = await stat(path);
        if ((info.mode & 0o077) !== 0) {
          console.error(
            JSON.stringify({
              level: 'error',
              message: 'issuer private key file is readable by group or others; refusing to start',
              path,
            }),
          );
          process.exit(1);
        }
      }
    }
  }

  const keyId = process.env.ISSUER_KEY_ID;
  if (!keyId) throw new Error('ISSUER_KEY_ID is required.');

  const issuer = new IssuerService({
    privateKeyPem,
    passphrase: secrets.privateKeyPassphrase,
    signer,
    keyId,
    issuer: process.env.ISSUER_NAME ?? 'issuer-service',
  });

  const rateLimiter = new MemoryRateLimiter();

  const server = createServer((req, res) => {
    applySecurityHeaders(res);
    void handle(req, res, issuer, secrets.apiToken, rateLimiter).catch((error: unknown) => {
      console.error(JSON.stringify({ level: 'error', message: 'issuer request failed', error: String(error) }));
      if (!res.headersSent) sendJson(res, 500, { error: 'INTERNAL_ERROR' });
      else if (!res.writableEnded) res.destroy();
    });
  });

  server.headersTimeout = 5_000;
  server.requestTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(Number(process.env.ISSUER_PORT ?? '4200'), process.env.ISSUER_HOST ?? '127.0.0.1', () => resolve());
  });

  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 4200;
  console.log(`ISSUER_LISTENING ${port}`);

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(JSON.stringify({ level: 'info', message: 'issuer shutting down', signal }));
    const force = setTimeout(() => process.exit(1), 8_000);
    force.unref();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  if (process.env.GATEWAY_DEV_CONTROL === '1') {
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
      if (chunk.includes('shutdown')) shutdown('dev-control');
    });
    process.stdin.resume();
  }
}

async function handle(
  req: import('node:http').IncomingMessage,
  res: import('node:http').ServerResponse,
  issuer: IssuerService,
  apiToken: string,
  rateLimiter: MemoryRateLimiter,
): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://issuer.local');

  if (url.pathname === '/healthz' && req.method === 'GET') {
    sendJson(res, 200, { status: 'ok', service: 'ai-enforcement-issuer' });
    return;
  }

  if (url.pathname !== '/v1/issuer/permissions') {
    sendJson(res, 404, { error: 'NOT_FOUND' });
    return;
  }
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }

  const ip = req.socket.remoteAddress ?? 'unknown';
  const limit = await rateLimiter.consume(`issuer-request:${ip}`, 60, 60_000);
  if (!limit.allowed) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    sendJson(res, 429, { error: 'RATE_LIMITED' });
    return;
  }

  const token = extractBearer(req.headers.authorization);
  if (token === null || !safeEqual(token, apiToken)) {
    console.error(JSON.stringify({ level: 'warn', message: 'issuer_auth_failed', ip }));
    sendJson(res, 401, { error: 'UNAUTHORIZED' });
    return;
  }

  let body: { value: unknown };
  try {
    body = await readJsonBody(req, MAX_BODY_BYTES);
  } catch (error) {
    if (error instanceof HttpError) {
      sendJson(res, error.statusCode, { error: error.code, message: error.message });
      return;
    }
    throw error;
  }

  try {
    const signed = await issuer.sign(body.value);
    sendJson(res, 201, signed);
  } catch (error) {
    sendJson(res, 400, { error: 'INVALID_ISSUER_REQUEST', message: (error as Error).message });
  }
}

main().catch((error: unknown) => {
  console.error(JSON.stringify({ level: 'error', message: 'issuer failed to start', error: String(error) }));
  process.exit(1);
});
