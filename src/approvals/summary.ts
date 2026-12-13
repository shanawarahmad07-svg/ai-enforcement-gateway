import type { SendEmailArgs } from '../types.ts';

const MAX_BODY_PREVIEW = 2_000;

/**
 * Bounded preview shown to the human approver. The enforcement audit chain only
 * stores a hash; this summary is deliberately separate and documented as
 * containing message content.
 */
export function buildSendEmailApprovalSummary(args: SendEmailArgs): Record<string, unknown> {
  const truncated = args.body.length > MAX_BODY_PREVIEW;
  return {
    kind: 'send_email',
    to: [...args.to],
    recipient_count: args.to.length,
    subject: args.subject,
    body_preview: truncated ? args.body.slice(0, MAX_BODY_PREVIEW) : args.body,
    body_truncated: truncated,
    body_length: args.body.length,
    reply_to: args.reply_to ?? null,
  };
}
