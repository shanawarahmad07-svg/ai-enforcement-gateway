import { loadLocalEnv } from '../src/util/loadEnv.ts';
import { checkBaseUrl } from '../src/util/url.ts';

/**
 * Operator command-line console for supervised tasks and approvals.
 *
 * Usage:
 *   npm run approvals -- list --org org_demo [--status pending] [--limit 50]
 *   npm run approvals -- tasks --org org_demo [--status active]
 *   npm run approvals -- approve <approval_id> --org org_demo [--reason "text"]
 *   npm run approvals -- reject  <approval_id> --org org_demo [--reason "text"]
 *   npm run approvals -- complete <task_id> --org org_demo [--status cancelled]
 *
 * The token is read from AEG_ADMIN_TOKEN (falling back to ADMIN_BOOTSTRAP_TOKEN)
 * and never printed. The browser console is served at /console.
 */

loadLocalEnv();

const args = process.argv.slice(2);

function opt(name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
}

function fail(message: string): never {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

const command = args[0];
if (!command) {
  fail('Missing command: list | tasks | approve | reject | complete');
}

const base = checkBaseUrl(opt('url') ?? process.env.AEG_GATEWAY_URL ?? 'http://127.0.0.1:4100');
if (!base.ok) fail(`GATEWAY URL ${base.reason}`);
const baseUrl = base.url;

const token = process.env.AEG_ADMIN_TOKEN ?? process.env.ADMIN_BOOTSTRAP_TOKEN;
if (!token) fail('Set AEG_ADMIN_TOKEN (or ADMIN_BOOTSTRAP_TOKEN) in the environment.');

const org = opt('org');
if (!org) fail('Missing required --org.');

async function request(path: string, init: RequestInit = {}): Promise<unknown> {
  const url = new URL(path, baseUrl);
  if (!url.searchParams.has('org_id')) url.searchParams.set('org_id', org as string);
  const response = await fetch(url, {
    ...init,
    headers: {
      authorization: `Bearer ${token}`,
      ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(init.headers as Record<string, string> | undefined),
    },
    redirect: 'error',
  });
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!response.ok) {
    console.error(JSON.stringify({ status: response.status, body }, null, 2));
    process.exit(1);
  }
  return body;
}

function limit(): string {
  const raw = opt('limit') ?? '50';
  if (!/^[0-9]{1,3}$/.test(raw)) fail('--limit must be an integer between 1 and 500.');
  return raw;
}

async function main(): Promise<void> {
  if (command === 'list') {
    const status = opt('status');
    const suffix = status ? `&status=${encodeURIComponent(status)}` : '';
    const body = await request(`/v1/admin/approvals?limit=${limit()}${suffix}`);
    console.log(JSON.stringify(body, null, 2));
    return;
  }

  if (command === 'tasks') {
    const status = opt('status');
    const suffix = status ? `&status=${encodeURIComponent(status)}` : '';
    const body = await request(`/v1/admin/supervised-tasks?limit=${limit()}${suffix}`);
    console.log(JSON.stringify(body, null, 2));
    return;
  }

  const id = args[1];
  if (!id) fail(`Missing id for "${command}".`);

  if (command === 'approve' || command === 'reject') {
    const body = await request(`/v1/admin/approvals/${encodeURIComponent(id)}/${command}`, {
      method: 'POST',
      body: JSON.stringify({ reason: opt('reason') ?? `operator ${command}` }),
    });
    console.log(JSON.stringify(body, null, 2));
    return;
  }

  if (command === 'complete') {
    const status = opt('status') === 'cancelled' ? 'cancelled' : 'completed';
    const body = await request(`/v1/admin/supervised-tasks/${encodeURIComponent(id)}/complete`, {
      method: 'POST',
      body: JSON.stringify({ status }),
    });
    console.log(JSON.stringify(body, null, 2));
    return;
  }

  fail(`Unknown command "${command}". Use list | tasks | approve | reject | complete.`);
}

main().catch((error: unknown) => {
  fail(String(error));
});
