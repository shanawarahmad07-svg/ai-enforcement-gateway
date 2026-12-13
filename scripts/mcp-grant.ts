import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { loadLocalEnv } from '../src/util/loadEnv.ts';
import { checkBaseUrl } from '../src/util/url.ts';
import {
  buildPermissionPayload,
  issuePermission,
} from '../src/permissions/issuer.ts';
import type { SignedPermission } from '../src/permissions/types.ts';

/**
 * Development helper: create a signed permission for the local development
 * agent and register it with a running gateway.
 *
 * This is intentionally a local convenience, not a provisioning API. It uses
 * the development issuer private key in .data/issuer and the bootstrap
 * administrator token in .env. Production permissions must be issued by a
 * trusted service and stored in a permission store, never minted by the agent.
 */

loadLocalEnv();

const args = process.argv.slice(2);

function arg(name: string, fallback?: string): string {
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1] !== undefined) return args[index + 1] as string;
  if (fallback !== undefined) return fallback;
  throw new Error(`Missing required argument --${name}`);
}

function opt(name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  return index >= 0 ? args[index + 1] : undefined;
}

function fail(message: string): never {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

interface RegistryEntry {
  agent_id: string;
  org_id: string;
  credentials?: Array<{ scopes?: string[] }>;
}

async function readRegistry(): Promise<RegistryEntry> {
  const path = resolve('config/agents.json');
  if (!existsSync(path)) {
    fail('config/agents.json is missing. Run `npm run identity:init` first.');
  }
  const entries = JSON.parse(await readFile(path, 'utf8')) as RegistryEntry[];
  if (!Array.isArray(entries) || entries.length === 0) {
    fail('config/agents.json has no agents. Run `npm run identity:init` first.');
  }
  const wanted = opt('agent-id');
  const entry = wanted === undefined ? entries[0] : entries.find((candidate) => candidate.agent_id === wanted);
  if (entry === undefined) fail(`Agent ${wanted ?? ''} was not found in config/agents.json.`);
  return entry;
}

async function main(): Promise<void> {
  const adminToken = process.env.ADMIN_BOOTSTRAP_TOKEN;
  if (adminToken === undefined || adminToken.trim() === '') {
    fail('ADMIN_BOOTSTRAP_TOKEN is not set. Run `npm run identity:init` and start the gateway once.');
  }

  const agent = await readRegistry();
  const scopes = agent.credentials?.flatMap((credential) => credential.scopes ?? []) ?? [];
  if (!scopes.includes('tools:send_email')) {
    fail(`Agent ${agent.agent_id} does not have the tools:send_email scope in config/agents.json.`);
  }

  const privateKeyPath = resolve(opt('private-key') ?? './.data/issuer/private.pem');
  if (!existsSync(privateKeyPath)) {
    fail(`${privateKeyPath} is missing. Run \`npm run issuer:init\` first.`);
  }
  const keyIdPath = resolve(dirname(privateKeyPath), 'key-id');
  const keyId = existsSync(keyIdPath)
    ? (await readFile(keyIdPath, 'utf8')).trim()
    : (opt('key-id') ?? 'dev-issuer-1');
  const privateKeyPem = await readFile(privateKeyPath, 'utf8');

  const gatewayUrl =
    process.env.AEG_GATEWAY_URL ??
    `http://127.0.0.1:${process.env.GATEWAY_PORT ?? '4100'}`;
  const check = checkBaseUrl(gatewayUrl);
  if (!check.ok) fail(`Gateway URL ${check.reason}.`);

  const permission = opt('permission') ?? 'send_allowed';
  if (permission !== 'send_allowed' && permission !== 'draft_only') {
    fail('--permission must be send_allowed or draft_only.');
  }

  const taskId = opt('task') ?? `task_mcp_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(taskId)) {
    fail('--task must be 1-128 characters of [A-Za-z0-9._:-].');
  }

  const expiresInSeconds = Number(opt('expires-in') ?? '3600');
  if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0 || expiresInSeconds > 30 * 24 * 60 * 60) {
    fail('--expires-in must be between 1 second and 30 days.');
  }
  const maxUses = Number(opt('max-uses') ?? '5');
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
    fail('--max-uses must be an integer between 1 and 1000.');
  }

  const now = new Date();
  const signed: SignedPermission = issuePermission(
    buildPermissionPayload({
      org_id: agent.org_id,
      agent_id: agent.agent_id,
      task_id: taskId,
      permission,
      key_id: keyId,
      issuer: opt('issuer') ?? 'local-issuer',
      objective: opt('objective') ?? 'Development permission for the MCP stdio bridge demo.',
      issued_at: now,
      expires_at: new Date(now.getTime() + expiresInSeconds * 1000),
      max_uses: maxUses,
    }),
    privateKeyPem,
  );

  let response: Response;
  try {
    response = await fetch(`${gatewayUrl}/v1/admin/permissions`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(signed),
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    fail(
      `Could not reach the gateway at ${gatewayUrl}. Start it with \`npm run gateway\` and try again. ` +
        'If the gateway just started, wait for GATEWAY_LISTENING.',
    );
  }

  if (response.status !== 201 && response.status !== 200) {
    const body = await response.text();
    fail(`Permission registration failed: HTTP ${response.status} ${body.slice(0, 500)}`);
  }

  const defaultsPath = resolve('.data/mcp/defaults.json');
  await mkdir(dirname(defaultsPath), { recursive: true });
  const defaults = {
    gateway_url: gatewayUrl,
    agent_id: agent.agent_id,
    org_id: agent.org_id,
    task_id: taskId,
    permission_id: signed.payload.permission_id,
    permission,
    max_uses: maxUses,
    expires_at: signed.payload.expires_at,
    created_at: new Date().toISOString(),
    note: 'Development-only permission. Created by scripts/mcp-grant.ts. Do not commit.',
  };
  await writeFile(defaultsPath, `${JSON.stringify(defaults, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });

  console.log('Development permission registered.');
  console.log(JSON.stringify(defaults, null, 2));
  console.log('');
  console.log('Next: `npm run mcp:setup -- --install opencode` (or claude/cursor/all).');
  console.log(`The bridge will use task ${taskId} and permission ${signed.payload.permission_id} by default.`);
}

main().catch((error: unknown) => {
  console.error(`ERROR: ${(error as Error).message}`);
  process.exitCode = 1;
});
