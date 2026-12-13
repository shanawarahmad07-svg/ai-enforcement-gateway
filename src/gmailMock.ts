import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { randomUUID } from 'node:crypto';
import { applySecurityHeaders, readJsonBody, sendJson } from './util/http.ts';
import { safeEqual } from './util/hash.ts';
import { loadLocalEnv } from './util/loadEnv.ts';

loadLocalEnv();

/**
 * Stand-in for the Gmail API. It accepts sends ONLY with the gateway-held
 * bearer credential, and counts every accepted request. It exists so tests can
 * prove that blocked actions produce zero downstream calls.
 *
 * This is a test double. It is not a Gmail client and has no Gmail behaviour
 * beyond the single messages/send endpoint used by Phases 1 and 2.
 */

interface MockMessage {
  id: string;
  to: string[];
  subject: string;
  received_at: string;
  idempotency_key: string | null;
}

const PORT = Number(process.env.GMAIL_PORT ?? 4101);
const HOST = process.env.GMAIL_HOST ?? '127.0.0.1';
const TOKEN = process.env.GMAIL_MOCK_TOKEN;
const MODE = process.env.GMAIL_MOCK_MODE ?? 'ok';

if (!TOKEN || TOKEN.length < 16) {
  console.error('GMAIL_MOCK_TOKEN must be set to a secret of at least 16 characters.');
  process.exit(1);
}

let authorizedSendRequests = 0;
let rejectedRequests = 0;
const messages: MockMessage[] = [];
const byIdempotencyKey = new Map<string, MockMessage>();

const server = createServer((req, res) => {
  handle(req, res).catch((error: unknown) => {
    console.error(String(error));
    if (!res.headersSent) sendJson(res, 500, { error: 'MOCK_ERROR' });
  });
});

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  applySecurityHeaders(res);
  const url = new URL(req.url ?? '/', 'http://mock.local');

  if (url.pathname === '/healthz' && req.method === 'GET') {
    sendJson(res, 200, { status: 'ok', service: 'gmail-mock' });
    return;
  }

  if (url.pathname === '/_stats' && req.method === 'GET') {
    sendJson(res, 200, {
      authorizedSendRequests,
      rejectedRequests,
      messages: messages.map((message) => ({ id: message.id, to: message.to, subject: message.subject })),
    });
    return;
  }

  const header = req.headers.authorization;
  const authorized =
    typeof header === 'string' && header.startsWith('Bearer ') && safeEqual(header.slice(7), TOKEN as string);
  if (!authorized) {
    rejectedRequests++;
    sendJson(res, 401, { error: 'UNAUTHORIZED' });
    return;
  }

  if (url.pathname === '/gmail/v1/users/me/messages' && req.method === 'GET') {
    const key = url.searchParams.get('clientRequestId');
    const message = key === null ? undefined : byIdempotencyKey.get(key);
    if (!message) {
      sendJson(res, 404, { error: 'NOT_FOUND' });
      return;
    }
    sendJson(res, 200, { id: message.id, threadId: message.id });
    return;
  }

  if (url.pathname !== '/gmail/v1/users/me/messages/send' || req.method !== 'POST') {
    sendJson(res, 404, { error: 'NOT_FOUND' });
    return;
  }

  let body: { value: unknown };
  try {
    body = await readJsonBody(req, 200_000);
  } catch {
    sendJson(res, 400, { error: 'INVALID_ARGUMENTS' });
    return;
  }
  const args = body.value as Record<string, unknown>;
  const to = Array.isArray(args.to) ? args.to.filter((x): x is string => typeof x === 'string') : [];
  if (to.length === 0 || typeof args.subject !== 'string' || typeof args.body !== 'string') {
    sendJson(res, 400, { error: 'INVALID_ARGUMENTS' });
    return;
  }

  authorizedSendRequests++;

  const rawKey = req.headers['x-aeg-idempotency-key'];
  const idempotencyKey = typeof rawKey === 'string' && rawKey.length > 0 ? rawKey : null;
  if (idempotencyKey !== null) {
    const existing = byIdempotencyKey.get(idempotencyKey);
    if (existing) {
      sendJson(res, 200, { id: existing.id, threadId: existing.id, deduplicated: true });
      return;
    }
  }

  if (MODE === 'error') {
    // Simulate a provider-side failure where acceptance is ambiguous.
    sendJson(res, 500, { error: 'PROVIDER_ERROR' });
    return;
  }

  const message: MockMessage = {
    id: randomUUID(),
    to,
    subject: args.subject,
    received_at: new Date().toISOString(),
    idempotency_key: idempotencyKey,
  };
  messages.push(message);
  if (idempotencyKey !== null) byIdempotencyKey.set(idempotencyKey, message);

  if (MODE === 'accept_then_error') {
    // Simulate a provider that stored the message but returned an ambiguous 5xx.
    sendJson(res, 500, { error: 'PROVIDER_ERROR_AFTER_ACCEPT' });
    return;
  }

  sendJson(res, 200, { id: message.id, threadId: message.id });
}

server.listen(PORT, HOST, () => {
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : PORT;
  console.log(`GMAIL_MOCK_LISTENING ${port}`);
});

// Test/dev-only graceful shutdown channel. Disabled unless explicitly enabled.
if (process.env.DEV_CONTROL === '1') {
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk: string) => {
    if (chunk.includes('shutdown')) {
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 2_000).unref();
    }
  });
  process.stdin.resume();
}
