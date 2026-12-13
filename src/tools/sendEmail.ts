import type { SendEmailArgs } from '../types.ts';
import { validateSendEmailRequest } from '../validation.ts';
import type { ToolDescriptor, NormalizedInvocation } from './contract.ts';
import { buildToolManifest, type ToolManifest } from './manifest.ts';

export const SEND_EMAIL_TOOL_NAME = 'send_email';
export const SEND_EMAIL_REQUIRED_SCOPE = 'tools:send_email';

/**
 * `send_email` descriptor. The validator is the existing strict request
 * validator, so the manifest does not create a second, weaker input path.
 */
export const SEND_EMAIL_DESCRIPTOR: ToolDescriptor<SendEmailArgs> = {
  name: SEND_EMAIL_TOOL_NAME,
  version: '1.0.0',
  action: 'send_email',
  resource: 'email',
  description:
    'Send an email through the enforcement gateway. Requires a task_id, a signed permission_id, and an Idempotency-Key header.',
  required_scope: SEND_EMAIL_REQUIRED_SCOPE,
  transports: ['http', 'mcp', 'langgraph', 'sdk'],
  input_schema: {
    type: 'object',
    additionalProperties: false,
    required: ['to', 'subject', 'body'],
    properties: {
      to: {
        oneOf: [
          { type: 'string' },
          { type: 'array', items: { type: 'string' }, maxItems: 10 },
        ],
      },
      subject: { type: 'string' },
      body: { type: 'string' },
      reply_to: { type: 'string' },
    },
  },
  validate(envelope: unknown): NormalizedInvocation<SendEmailArgs> {
    const request = validateSendEmailRequest(envelope);
    return {
      tool: SEND_EMAIL_TOOL_NAME,
      action: 'send_email',
      resource: 'email',
      task_id: request.task_id,
      permission_id: request.permission_id,
      args: request.args,
    };
  },
};

/** The manifest used by the gateway process. One place decides what is registered. */
export function createGatewayToolManifest(version = '1.0.0'): ToolManifest {
  return buildToolManifest([SEND_EMAIL_DESCRIPTOR], version);
}
