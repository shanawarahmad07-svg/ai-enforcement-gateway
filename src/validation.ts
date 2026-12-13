import type { SendEmailArgs } from './types.ts';

export class ValidationError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ValidationError';
    this.code = code;
  }
}

export interface ValidatedRequest {
  task_id: string;
  permission_id: string;
  args: SendEmailArgs;
}

export const MAX_RECIPIENTS = 10;
const MAX_SUBJECT_LENGTH = 200;
const MAX_BODY_LENGTH = 50_000;
const MAX_EMAIL_LENGTH = 254;

const EMAIL_RE =
  /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const TASK_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const PERMISSION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const IDEMPOTENCY_KEY_RE = /^[A-Za-z0-9._:-]{8,128}$/;
const HEADER_CONTROL_RE = /[\u0000-\u001F\u007F\u2028\u2029]/;
const BODY_CONTROL_RE = /[\u0000\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/;

/** Validates the exact request envelope. Unknown fields are rejected outright. */
export function validateSendEmailRequest(raw: unknown): ValidatedRequest {
  assertPlainObject(raw, 'BODY_NOT_OBJECT', 'Request body must be a JSON object.');
  const body = raw as Record<string, unknown>;
  rejectUnknownKeys(body, ['task_id', 'permission_id', 'arguments'], 'body');

  const taskId = validateTaskId(body.task_id);
  const permissionId = validatePermissionId(body.permission_id);
  const args = validateSendEmailArgs(body.arguments);
  return { task_id: taskId, permission_id: permissionId, args };
}

export function validateSendEmailArgs(raw: unknown): SendEmailArgs {
  assertPlainObject(raw, 'INVALID_ARGUMENTS', 'arguments must be a JSON object.');
  const argObject = raw as Record<string, unknown>;
  rejectUnknownKeys(argObject, ['to', 'subject', 'body', 'reply_to'], 'arguments');

  const recipients = normalizeRecipients(argObject.to);
  const subject = validateSubject(argObject.subject);
  const text = validateBody(argObject.body);
  const replyTo = argObject.reply_to === undefined ? undefined : validateEmail(argObject.reply_to, 'reply_to');

  const result: SendEmailArgs = { to: recipients, subject, body: text };
  if (replyTo !== undefined) result.reply_to = replyTo;
  return result;
}

export function validateTaskId(value: unknown): string {
  if (typeof value !== 'string' || !TASK_ID_RE.test(value)) {
    throw new ValidationError('INVALID_TASK_ID', 'task_id must be 1-128 characters of [A-Za-z0-9._:-].');
  }
  return value;
}

export function validatePermissionId(value: unknown): string {
  if (typeof value !== 'string' || !PERMISSION_ID_RE.test(value)) {
    throw new ValidationError('INVALID_PERMISSION_ID', 'permission_id must be a UUID.');
  }
  return value;
}

export function validateIdempotencyKey(value: unknown): string {
  if (typeof value !== 'string' || !IDEMPOTENCY_KEY_RE.test(value)) {
    throw new ValidationError(
      'INVALID_IDEMPOTENCY_KEY',
      'Idempotency-Key must be 8-128 characters of [A-Za-z0-9._:-].',
    );
  }
  return value;
}

function normalizeRecipients(value: unknown): string[] {
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0) throw new ValidationError('INVALID_RECIPIENT', 'At least one recipient is required.');
  if (list.length > MAX_RECIPIENTS) {
    throw new ValidationError(
      'RECIPIENT_LIMIT',
      `Phase 2 accepts at most ${MAX_RECIPIENTS} recipients. Larger sends require the Phase 3 approval flow.`,
    );
  }

  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const entry of list) {
    const email = validateEmail(entry, 'to');
    if (!seen.has(email)) {
      seen.add(email);
      normalized.push(email);
    }
  }
  return normalized;
}

function validateEmail(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new ValidationError('INVALID_EMAIL', `${field} must contain email addresses as strings.`);
  }
  const email = value.trim();
  if (email.length === 0 || email.length > MAX_EMAIL_LENGTH) {
    throw new ValidationError('INVALID_EMAIL', `${field} contains an email with an invalid length.`);
  }
  if (HEADER_CONTROL_RE.test(email) || !EMAIL_RE.test(email)) {
    throw new ValidationError('INVALID_EMAIL', `${field} contains an invalid email address.`);
  }
  const at = email.lastIndexOf('@');
  const local = email.slice(0, at);
  const domain = email.slice(at + 1).toLowerCase();
  if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    throw new ValidationError('INVALID_EMAIL', `${field} contains an invalid email address.`);
  }
  return `${local}@${domain}`;
}

function validateSubject(value: unknown): string {
  if (typeof value !== 'string') throw new ValidationError('INVALID_SUBJECT', 'subject must be a string.');
  const subject = value.trim();
  if (subject.length === 0) throw new ValidationError('INVALID_SUBJECT', 'subject must not be empty.');
  if (subject.length > MAX_SUBJECT_LENGTH) {
    throw new ValidationError('INVALID_SUBJECT', `subject must be at most ${MAX_SUBJECT_LENGTH} characters.`);
  }
  if (HEADER_CONTROL_RE.test(subject)) {
    throw new ValidationError('INVALID_SUBJECT', 'subject must not contain control characters or line breaks.');
  }
  return subject;
}

function validateBody(value: unknown): string {
  if (typeof value !== 'string') throw new ValidationError('INVALID_BODY', 'body must be a string.');
  if (value.length > MAX_BODY_LENGTH) {
    throw new ValidationError('INVALID_BODY', `body must be at most ${MAX_BODY_LENGTH} characters.`);
  }
  if (BODY_CONTROL_RE.test(value)) {
    throw new ValidationError('INVALID_BODY', 'body contains disallowed control characters.');
  }
  return value;
}

function assertPlainObject(value: unknown, code: string, message: string): asserts value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ValidationError(code, message);
  }
}

function rejectUnknownKeys(object: Record<string, unknown>, allowed: string[], where: string): void {
  for (const key of Object.keys(object)) {
    if (!allowed.includes(key)) {
      throw new ValidationError('UNKNOWN_FIELD', `Unknown field "${key}" in ${where}; request rejected.`);
    }
  }
}
