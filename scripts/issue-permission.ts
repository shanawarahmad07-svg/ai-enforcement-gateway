import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import {
  buildPermissionPayload,
  generateIssuerKeyPair,
  issuePermission,
} from '../src/permissions/issuer.ts';
import type { PermissionAction, PermissionPayload, SignedPermission } from '../src/permissions/types.ts';

const command = process.argv[2];
const args = process.argv.slice(3);

function arg(name: string, fallback?: string): string {
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1] !== undefined) return args[index + 1] as string;
  if (fallback !== undefined) return fallback;
  throw new Error(`Missing required argument --${name}`);
}

function hasFlag(name: string): boolean {
  return args.includes(`--${name}`);
}

function usage(): never {
  console.error(`Usage:
  node scripts/issue-permission.ts init [--key-id dev-issuer-1] [--private-key ./.data/issuer/private.pem] [--public-keys ./config/public-keys.json] [--force]
  node scripts/issue-permission.ts issue --org <org_id> --agent <agent_id> --task <task_id> [--permission draft_only|send_allowed] [--max-uses 1] [--expires-in 3600] [--key-id <id>] [--private-key <path>] [--out <file>]

The private key is never printed. Keep it out of source control.`);
  process.exit(1);
}

async function init(): Promise<void> {
  const keyId = arg('key-id', 'dev-issuer-1');
  const privateKeyPath = resolve(arg('private-key', './.data/issuer/private.pem'));
  const publicKeysPath = resolve(arg('public-keys', './config/public-keys.json'));
  const keyIdPath = resolve(dirname(privateKeyPath), 'key-id');

  if (existsSync(privateKeyPath) && !hasFlag('force')) {
    throw new Error(`${privateKeyPath} already exists. Refusing to overwrite an issuer private key without --force.`);
  }

  const keyPair = generateIssuerKeyPair(keyId);
  await mkdir(dirname(privateKeyPath), { recursive: true });
  await mkdir(dirname(publicKeysPath), { recursive: true });
  await writeFile(privateKeyPath, keyPair.private_key_pem, { encoding: 'utf8', mode: 0o600 });
  await writeFile(keyIdPath, `${keyId}\n`, 'utf8');

  let publicKeys: Record<string, string> = {};
  if (existsSync(publicKeysPath)) {
    publicKeys = JSON.parse(await readFile(publicKeysPath, 'utf8')) as Record<string, string>;
  }
  publicKeys[keyId] = keyPair.public_key_base64;
  await writeFile(publicKeysPath, `${JSON.stringify(publicKeys, null, 2)}\n`, 'utf8');

  console.log(
    JSON.stringify(
      {
        status: 'created',
        key_id: keyId,
        private_key_path: privateKeyPath,
        public_keys_path: publicKeysPath,
        note: 'Set PERMISSION_PUBLIC_KEYS_PATH to the public keys path. Guard the private key.',
      },
      null,
      2,
    ),
  );
}

async function issue(): Promise<void> {
  const privateKeyPath = resolve(arg('private-key', './.data/issuer/private.pem'));
  const keyIdPath = resolve(dirname(privateKeyPath), 'key-id');
  const keyId = arg('key-id', existsSync(keyIdPath) ? (await readFile(keyIdPath, 'utf8')).trim() : 'dev-issuer-1');
  const privateKeyPem = await readFile(privateKeyPath, 'utf8');

  const permission = arg('permission', 'draft_only');
  if (permission !== 'draft_only' && permission !== 'send_allowed') {
    throw new Error('--permission must be draft_only or send_allowed.');
  }

  const actions = arg('actions', 'send_email')
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  if (actions.length !== 1 || actions[0] !== 'send_email') {
    throw new Error('Phase 3 supports exactly one action: send_email.');
  }

  const expiresInSeconds = Number(arg('expires-in', '3600'));
  if (!Number.isFinite(expiresInSeconds) || expiresInSeconds <= 0) {
    throw new Error('--expires-in must be a positive number of seconds.');
  }
  if (expiresInSeconds > 30 * 24 * 60 * 60) {
    throw new Error('--expires-in must not exceed 30 days (the gateway maximum permission lifetime).');
  }
  const maxUses = Number(arg('max-uses', '1'));
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 1000) {
    throw new Error('--max-uses must be an integer between 1 and 1000.');
  }

  const now = new Date();
  const payload: PermissionPayload = buildPermissionPayload({
    org_id: arg('org'),
    agent_id: arg('agent'),
    task_id: arg('task'),
    permission,
    actions: actions as PermissionAction[],
    key_id: keyId,
    issuer: arg('issuer', 'local-issuer'),
    objective: arg('objective', ''),
    permission_id: arg('permission-id', randomUUID()),
    issued_at: now,
    expires_at: new Date(now.getTime() + expiresInSeconds * 1000),
    max_uses: maxUses,
  });

  const signed: SignedPermission = issuePermission(payload, privateKeyPem);
  const outPath = args.includes('--out') ? resolve(arg('out')) : null;
  if (outPath) {
    await writeFile(outPath, `${JSON.stringify(signed, null, 2)}\n`, 'utf8');
    console.log(JSON.stringify({ status: 'issued', permission_id: payload.permission_id, out: outPath }, null, 2));
  } else {
    console.log(JSON.stringify(signed, null, 2));
  }
}

try {
  if (command === 'init') await init();
  else if (command === 'issue') await issue();
  else usage();
} catch (error) {
  console.error(`ERROR: ${(error as Error).message}`);
  process.exit(1);
}
