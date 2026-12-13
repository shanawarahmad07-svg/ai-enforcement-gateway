import type { IncomingMessage, ServerResponse } from 'node:http';

export class HttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly rawBody: string | null;

  constructor(statusCode: number, code: string, message: string, rawBody: string | null = null) {
    super(message);
    this.name = 'HttpError';
    this.statusCode = statusCode;
    this.code = code;
    this.rawBody = rawBody;
  }
}

export interface SecurityHeaderOptions {
  /** Emit HSTS only when this response is actually delivered over TLS. */
  hsts?: boolean;
}

export function applySecurityHeaders(res: ServerResponse, options: SecurityHeaderOptions = {}): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "default-src 'none'");
  res.setHeader('Cache-Control', 'no-store');
  if (options.hsts === true) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  }
}

export function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  if (res.headersSent) return;
  const payload = JSON.stringify(body);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(payload));
  res.end(payload);
}

/** Reads a JSON object body with a hard byte cap, independent of Content-Length. */
export async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<{ value: unknown; raw: string }> {
  const contentType = req.headers['content-type'];
  if (typeof contentType !== 'string' || !/^application\/json(\s*;|$)/i.test(contentType)) {
    throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json.');
  }

  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new HttpError(413, 'BODY_TOO_LARGE', `Request body exceeds ${maxBytes} bytes.`);
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buffer = chunk as Buffer;
    total += buffer.length;
    if (total > maxBytes) {
      throw new HttpError(413, 'BODY_TOO_LARGE', `Request body exceeds ${maxBytes} bytes.`);
    }
    chunks.push(buffer);
  }

  const raw = Buffer.concat(chunks).toString('utf8');
  if (raw.trim() === '') throw new HttpError(400, 'EMPTY_BODY', 'Request body is empty.', raw);

  try {
    return { value: JSON.parse(raw), raw };
  } catch {
    throw new HttpError(400, 'INVALID_JSON', 'Request body is not valid JSON.', raw);
  }
}

/** Discards any unread request body so the socket can be reused safely. */
export function drainRequest(req: IncomingMessage): void {
  if (!req.readableEnded && !req.destroyed) req.resume();
}
