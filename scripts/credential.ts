import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { generateToken, hashToken } from '../src/identity/tokens.ts';
import { loadLocalEnv } from '../src/util/loadEnv.ts';

/**
 * Development identity bootstrap.
 *
 * This script creates local development secrets and a scoped agent credential.
 * It writes secrets only to `.env` (git-ignored) and never prints the pepper or
 * administrator token. The agent token is printed exactly once.
 *
 * Production credentials must be issued through the admin API and stored in a
 * secret manager. This script is not a production provisioning tool.
 */

loadLocalEnv();

const args = process.argv.slice(2);
const command = args[0] ?? 'help';

function arg(name: string, fallback?: string): string {
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1] !== undefined) return args[index + 1] as string;
  if (fallback !== undefined) return fallback;
  throw new Error(`Missing required argument --${name}`);
}

function hasFlag(name: string): boolean {
  return args.includes(`--${name}`);
}

const envPath = resolve('.env');
const registryPath = resolve('config/agents.json');

async function readEnvFile(): Promise<string> {
  return existsSync(envPath) ? readFile(envPath, 'utf8') : '';
}

function readEnvValue(text: string, key: string): string | undefined {
  const match = new RegExp(`^\\s*${key}\\s*=\\s*(.*)$`, 'm').exec(text);
  if (!match?.[1]) return undefined;
  return match[1].replace(/^["']|["']$/g, '');
}

function setEnvValue(text: string, key: string, value: string): string {
  const line = `${key}=${value}`;
  const pattern = new RegExp(`^\\s*${key}\\s*=.*$`, 'm');
  if (pattern.test(text)) return text.replace(pattern, line);
  const base = text.length === 0 || text.endsWith('\n') ? text : `${text}\n`;
  return `${base}${line}\n`;
}

async function init(): Promise<void> {
  const force = hasFlag('force');
  const agentId = arg('agent-id', 'agent_demo');
  const orgId = arg('org-id', 'org_demo');

  let envText = await readEnvFile();
  if (/^\s*ADMIN_KEY\s*=/m.test(envText)) {
    console.warn(
      'WARNING: ADMIN_KEY is obsolete and the gateway will refuse to start while it is set. Remove it from .env.',
    );
  }

  // Treat empty values and the documented placeholders as "not configured".
  const usable = (value: string | undefined): string | undefined =>
    value === undefined || value.length === 0 || value.startsWith('replace-with') ? undefined : value;

  const pepper = usable(readEnvValue(envText, 'CREDENTIAL_PEPPER')) ?? randomBytes(32).toString('base64url');
  const adminToken = usable(readEnvValue(envText, 'ADMIN_BOOTSTRAP_TOKEN')) ?? generateToken('adm').token;
  const gmailToken =
    usable(readEnvValue(envText, 'GMAIL_MOCK_TOKEN')) ?? `dev-gmail-${randomBytes(24).toString('base64url')}`;

  envText = setEnvValue(envText, 'CREDENTIAL_PEPPER', pepper);
  envText = setEnvValue(envText, 'ADMIN_BOOTSTRAP_TOKEN', adminToken);
  envText = setEnvValue(envText, 'GMAIL_MOCK_TOKEN', gmailToken);
  await writeFile(envPath, envText, { encoding: 'utf8', mode: 0o600 });

  if (existsSync(registryPath) && !force) {
    console.log(
      JSON.stringify(
        {
          status: 'env_ready',
          registry: registryPath,
          notice:
            'config/agents.json already exists. Re-run with --force to replace it with a new development credential.',
          next: 'Start the gateway, then use the admin API to issue scoped credentials.',
        },
        null,
        2,
      ),
    );
    return;
  }

  const { credential_id, token } = generateToken('aeg', randomUUID());
  const registry = [
    {
      agent_id: agentId,
      org_id: orgId,
      name: 'Development agent',
      active: true,
      allowed_ips: [],
      credentials: [
        {
          credential_id,
          key_hash: hashToken(token, pepper),
          scopes: ['tools:send_email'],
          signing_public_key: null,
          expires_at: null,
        },
      ],
    },
  ];
  await writeFile(registryPath, `${JSON.stringify(registry, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  envText = setEnvValue(envText, 'DEV_AGENT_TOKEN', token);
  await writeFile(envPath, envText, { encoding: 'utf8', mode: 0o600 });

  console.log(
    JSON.stringify(
      {
        status: 'created',
        agent_id: agentId,
        org_id: orgId,
        credential_id,
        token,
        token_notice: 'The agent token is shown once. It is also written to DEV_AGENT_TOKEN in .env for local use.',
        env: envPath,
        registry: registryPath,
      },
      null,
      2,
    ),
  );
}

async function createAgent(): Promise<void> {
  const pepper = process.env.CREDENTIAL_PEPPER;
  if (!pepper || pepper.length < 32) {
    throw new Error('CREDENTIAL_PEPPER must be set (run `node scripts/credential.ts init` first).');
  }
  const agentId = arg('agent-id');
  const orgId = arg('org-id');
  const scopes = arg('scopes', 'tools:send_email')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);

  const registry = existsSync(registryPath)
    ? (JSON.parse(await readFile(registryPath, 'utf8')) as Array<Record<string, unknown>>)
    : [];
  if (registry.some((entry) => entry.agent_id === agentId)) {
    throw new Error(`Agent ${agentId} already exists in ${registryPath}.`);
  }

  const { credential_id, token } = generateToken('aeg');
  registry.push({
    agent_id: agentId,
    org_id: orgId,
    name: undefined,
    active: true,
    allowed_ips: [],
    credentials: [
      {
        credential_id,
        key_hash: hashToken(token, pepper),
        scopes,
        signing_public_key: null,
        expires_at: null,
      },
    ],
  });
  await writeFile(registryPath, `${JSON.stringify(registry, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  console.log(JSON.stringify({ status: 'created', agent_id: agentId, credential_id, token }, null, 2));
}

async function main(): Promise<void> {
  if (command === 'init') return init();
  if (command === 'agent') return createAgent();
  console.log(`Usage:
  node scripts/credential.ts init [--force] [--agent-id agent_demo] [--org-id org_demo]
  node scripts/credential.ts agent --agent-id <id> --org-id <id> [--scopes tools:send_email]

The init command writes local development secrets to .env and a scoped agent
credential to config/agents.json. Production credentials are issued through the
admin API and stored in a secret manager.`);
}

main().catch((error: unknown) => {
  console.error(`ERROR: ${(error as Error).message}`);
  process.exit(1);
});
