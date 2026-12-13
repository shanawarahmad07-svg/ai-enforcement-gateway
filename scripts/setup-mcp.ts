import { existsSync, readFileSync } from 'node:fs';
import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadLocalEnv } from '../src/util/loadEnv.ts';
import { checkBaseUrl } from '../src/util/url.ts';
import {
  DEFAULT_SERVER_NAME,
  buildOpenCodeServerEntry,
  buildStdioServerEntry,
  claudeDesktopConfigPath,
  cursorConfigPath,
  mergeMcpServersConfig,
  mergeOpenCodeConfig,
  openCodeConfigPath,
  type BridgeServerSpec,
} from '../src/mcp/config.ts';

/**
 * One-command MCP setup.
 *
 * Generates (and optionally installs) the stdio MCP server entry for Claude
 * Desktop, Cursor and OpenCode. This is a development convenience: it uses the
 * local development agent token from .env and embeds it in the host config.
 * Production deployments should obtain the token from a secret broker.
 */

loadLocalEnv();

type Target = 'claude' | 'cursor' | 'opencode';

const args = process.argv.slice(2);

function arg(name: string): string | undefined {
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1] !== undefined) return args[index + 1];
  return undefined;
}

function hasFlag(name: string): boolean {
  return args.includes(`--${name}`);
}

function fail(message: string): never {
  console.error(`ERROR: ${message}`);
  process.exit(1);
}

function readEnv(key: string): string | undefined {
  const value = process.env[key];
  return value === undefined || value.trim() === '' ? undefined : value;
}

function isTarget(value: string): value is Target {
  return value === 'claude' || value === 'cursor' || value === 'opencode';
}

function parseTargets(): Target[] | null {
  const raw = arg('install');
  if (raw === undefined) return null;
  if (raw === 'all') return ['claude', 'cursor', 'opencode'];
  const parts = raw.split(',').map((value) => value.trim()).filter((value) => value !== '');
  if (parts.length === 0 || !parts.every(isTarget)) {
    fail('--install must be claude, cursor, opencode, all, or a comma-separated combination.');
  }
  return [...new Set(parts)];
}

interface DevDefaults {
  task_id?: string;
  permission_id?: string;
  gateway_url?: string;
}

async function readDevDefaults(): Promise<DevDefaults> {
  const path = resolve('.data/mcp/defaults.json');
  if (!existsSync(path)) return {};
  try {
    return JSON.parse(await readFile(path, 'utf8')) as DevDefaults;
  } catch {
    console.warn(`warning: ${path} is not valid JSON; ignoring it.`);
    return {};
  }
}

function parseJsonFile(path: string): unknown {
  if (!existsSync(path)) return undefined;
  const text = readFileSyncStripBom(path);
  try {
    return JSON.parse(text);
  } catch {
    fail(
      `${path} contains comments or invalid JSON. The setup script will not rewrite it; ` +
        'add the printed server entry by hand instead.',
    );
  }
}

function readFileSyncStripBom(path: string): string {
  return readFileSync(path, 'utf8').replace(/^\uFEFF/, '');
}

function timestamp(): string {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

async function writeJson(path: string, value: unknown): Promise<string | null> {
  await mkdir(dirname(path), { recursive: true });
  let backup: string | null = null;
  if (existsSync(path)) {
    backup = `${path}.aeg-backup-${timestamp()}`;
    await writeFile(backup, await readFile(path, 'utf8'), 'utf8');
  }
  const temp = `${path}.tmp-${process.pid}`;
  await writeFile(temp, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  await rename(temp, path);
  if (process.platform !== 'win32') await chmod(path, 0o600).catch(() => undefined);
  return backup;
}

function installedSummary(path: string, backup: string | null): string {
  return `${path}${backup === null ? '' : ` (backup: ${backup})`}`;
}

async function main(): Promise<void> {
  const token = arg('token') ?? readEnv('AEG_AGENT_TOKEN') ?? readEnv('DEV_AGENT_TOKEN');
  if (token === undefined) {
    fail(
      'No development agent token found. Run `npm run identity:init` first, or pass --token. ' +
        'Do not pass a production token on the command line; use AEG_AGENT_TOKEN instead.',
    );
  }

  const stored = await readDevDefaults();
  const taskId = arg('task-id') ?? stored.task_id ?? null;
  const permissionId = arg('permission-id') ?? stored.permission_id ?? null;
  if ((taskId === null) !== (permissionId === null)) {
    fail(
      'Pass both --task-id and --permission-id, or neither. ' +
        '`npm run mcp:grant` creates and stores a matched pair for you.',
    );
  }

  const gatewayUrl =
    arg('url') ?? readEnv('AEG_GATEWAY_URL') ?? stored.gateway_url ?? `http://127.0.0.1:${readEnv('GATEWAY_PORT') ?? '4100'}`;
  const urlCheck = checkBaseUrl(gatewayUrl);
  if (!urlCheck.ok) fail(`Gateway URL ${urlCheck.reason}.`);

  const spec: BridgeServerSpec = {
    gatewayUrl,
    token,
    bridgePath: fileURLToPath(new URL('../src/mcp/stdio.ts', import.meta.url)),
    nodePath: process.execPath,
    defaultTaskId: taskId,
    defaultPermissionId: permissionId,
    serverName: arg('server-name') ?? DEFAULT_SERVER_NAME,
  };
  const serverName = spec.serverName ?? DEFAULT_SERVER_NAME;
  const stdioEntry = buildStdioServerEntry(spec);
  const openCodeEntry = buildOpenCodeServerEntry(spec);

  const claudePath = claudeDesktopConfigPath();
  const cursorPath = cursorConfigPath();
  const openCodePath = openCodeConfigPath();

  const targets = parseTargets();
  const printOnly = hasFlag('print') || targets === null;

  if (printOnly && !hasFlag('print')) {
    console.log('No --install target given. Showing the configuration instead.\n');
  }

  console.log(`Gateway URL: ${gatewayUrl}`);
  console.log(`Server name: ${serverName}`);
  console.log(`Tool name:   ${serverName.replace(/[^A-Za-z0-9_-]/g, '_')}_send_email`);
  console.log(
    `Defaults:    ${taskId === null ? 'none (the model must supply task_id and permission_id)' : `task ${taskId}`}` +
      `${permissionId === null ? '' : `, permission ${permissionId}`}`,
  );
  console.log('');

  if (printOnly) {
    console.log('Claude Desktop / Cursor (mcpServers):');
    console.log(JSON.stringify({ mcpServers: { [serverName]: stdioEntry } }, null, 2));
    console.log('');
    console.log('OpenCode (mcp.servers):');
    console.log(JSON.stringify({ mcp: { servers: { [serverName]: openCodeEntry } } }, null, 2));
    console.log('');
    console.log(
      'To install automatically, run one of:\n' +
        '  npm run mcp:setup -- --install opencode\n' +
        '  npm run mcp:setup -- --install claude\n' +
        '  npm run mcp:setup -- --install cursor\n' +
        '  npm run mcp:setup -- --install all',
    );
    if (taskId === null) {
      console.log('\nNo default permission is configured. Run `npm run mcp:grant` while the gateway is running.');
    }
    return;
  }

  const selected = targets ?? [];
  if (selected.length === 0) fail('No install target selected.');
  const installAll = arg('install') === 'all';

  const results: string[] = [];
  for (const target of selected) {
    if (target === 'claude') {
      if (!existsSync(dirname(claudePath))) {
        if (installAll) {
          console.log(`Skipping Claude Desktop (not installed at ${dirname(claudePath)}).`);
          continue;
        }
        fail(
          `Claude Desktop config directory not found: ${dirname(claudePath)}. ` +
            'Install Claude Desktop, or use --install opencode/cursor or --print.',
        );
      }
      const merged = mergeMcpServersConfig(parseJsonFile(claudePath), serverName, stdioEntry);
      const backup = await writeJson(claudePath, merged);
      results.push(`Claude Desktop: ${installedSummary(claudePath, backup)}`);
    } else if (target === 'cursor') {
      if (!existsSync(dirname(cursorPath)) && installAll) {
        console.log(`Skipping Cursor (not installed at ${dirname(cursorPath)}).`);
        continue;
      }
      const merged = mergeMcpServersConfig(parseJsonFile(cursorPath), serverName, stdioEntry);
      const backup = await writeJson(cursorPath, merged);
      results.push(`Cursor:         ${installedSummary(cursorPath, backup)}`);
    } else {
      const merged = mergeOpenCodeConfig(parseJsonFile(openCodePath), serverName, openCodeEntry);
      const backup = await writeJson(openCodePath, merged);
      results.push(`OpenCode:       ${installedSummary(openCodePath, backup)}`);
    }
  }

  console.log('Installed MCP server:');
  for (const line of results) console.log(`  ${line}`);
  console.log('');
  console.log('Next:');
  console.log('  1. Make sure the gateway and the Gmail mock are running (`npm run gateway`, `npm run gmail-mock`).');
  console.log('  2. Reload the client: OpenCode reloads config automatically (use /reload if needed);');
  console.log('     restart Claude Desktop or Cursor.');
  console.log('  3. Call the tool, for example:');
  console.log(`       ${serverName.replace(/[^A-Za-z0-9_-]/g, '_')}_send_email`);
  if (taskId === null) {
    console.log('  4. No default permission is configured; run `npm run mcp:grant` first.');
  }
  console.log('');
  console.log(
    'NOTE: the generated host config contains the development agent token (mode 0600 where supported). ' +
      'Do not commit it. The model never sees this token; it is read by the bridge process.',
  );
}

main().catch((error: unknown) => {
  console.error(`ERROR: ${(error as Error).message}`);
  process.exitCode = 1;
});
