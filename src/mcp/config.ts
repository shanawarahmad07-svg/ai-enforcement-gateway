import { homedir } from 'node:os';
import { join } from 'node:path';

/**
 * Builds host configuration for the stdio MCP bridge.
 *
 * This module is pure so the generated snippets and merge behaviour can be
 * tested without touching a user's real Claude/Cursor/OpenCode config.
 */

export interface BridgeServerSpec {
  gatewayUrl: string;
  token: string;
  /** Absolute path to src/mcp/stdio.ts. */
  bridgePath: string;
  /** Node executable. Absolute by default so GUI hosts find the right runtime. */
  nodePath?: string;
  defaultTaskId?: string | null;
  defaultPermissionId?: string | null;
  serverName?: string;
}

export interface StdioServerEntry {
  command: string;
  args: string[];
  env: Record<string, string>;
}

export interface OpenCodeServerEntry {
  type: 'local';
  command: string[];
  environment: Record<string, string>;
  protocol: 'legacy';
  codemode: false;
}

export const DEFAULT_SERVER_NAME = 'ai-enforcement-gateway';

export function buildBridgeEnv(spec: BridgeServerSpec): Record<string, string> {
  const env: Record<string, string> = {
    AEG_GATEWAY_URL: spec.gatewayUrl,
    AEG_AGENT_TOKEN: spec.token,
  };
  if (nonEmpty(spec.defaultTaskId)) env.AEG_DEFAULT_TASK_ID = spec.defaultTaskId.trim();
  if (nonEmpty(spec.defaultPermissionId)) {
    env.AEG_DEFAULT_PERMISSION_ID = spec.defaultPermissionId.trim();
  }
  return env;
}

export function buildStdioServerEntry(spec: BridgeServerSpec): StdioServerEntry {
  return {
    command: spec.nodePath ?? 'node',
    args: [spec.bridgePath],
    env: buildBridgeEnv(spec),
  };
}

export function buildOpenCodeServerEntry(spec: BridgeServerSpec): OpenCodeServerEntry {
  const stdio = buildStdioServerEntry(spec);
  return {
    type: 'local',
    command: [stdio.command, ...stdio.args],
    environment: stdio.env,
    // The gateway implements the classic initialize handshake, not the
    // 2026-07-28 `server/discover` probe. Skipping the probe avoids a timeout.
    protocol: 'legacy',
    // Keep the protected tool on the native tool list so it is visible and
    // subject to the normal permission rules.
    codemode: false,
  };
}

/** Merges a `mcpServers.<name>` entry (Claude Desktop, Cursor) without dropping other servers. */
export function mergeMcpServersConfig(
  existing: unknown,
  name: string,
  entry: StdioServerEntry,
): Record<string, unknown> {
  const root = existing === undefined || existing === null ? {} : existing;
  if (!isPlainObject(root)) {
    throw new Error('Existing MCP host config is not a JSON object; refusing to overwrite it.');
  }
  const current = root.mcpServers;
  if (current !== undefined && !isPlainObject(current)) {
    throw new Error('Existing "mcpServers" value is not a JSON object; refusing to overwrite it.');
  }
  return {
    ...root,
    mcpServers: { ...(current ?? {}), [name]: entry },
  };
}

/** Merges `mcp.servers.<name>` into an OpenCode config without dropping other settings. */
export function mergeOpenCodeConfig(
  existing: unknown,
  name: string,
  entry: OpenCodeServerEntry,
): Record<string, unknown> {
  const root = existing === undefined || existing === null ? {} : existing;
  if (!isPlainObject(root)) {
    throw new Error('Existing OpenCode config is not a JSON object; refusing to overwrite it.');
  }
  const currentMcp = root.mcp;
  if (currentMcp !== undefined && !isPlainObject(currentMcp)) {
    throw new Error('Existing "mcp" value is not a JSON object; refusing to overwrite it.');
  }
  const mcp = currentMcp ?? {};
  const currentServers = mcp.servers;
  if (currentServers !== undefined && !isPlainObject(currentServers)) {
    throw new Error('Existing "mcp.servers" value is not a JSON object; refusing to overwrite it.');
  }
  return {
    ...root,
    mcp: {
      ...mcp,
      servers: { ...(currentServers ?? {}), [name]: entry },
    },
  };
}

export function claudeDesktopConfigPath(
  platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  home: string = homedir(),
): string {
  if (platform === 'win32') {
    const appData = env.APPDATA;
    return join(
      appData !== undefined && appData !== '' ? appData : join(home, 'AppData', 'Roaming'),
      'Claude',
      'claude_desktop_config.json',
    );
  }
  if (platform === 'darwin') {
    return join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  }
  return join(env.XDG_CONFIG_HOME ?? join(home, '.config'), 'Claude', 'claude_desktop_config.json');
}

export function cursorConfigPath(
  _platform: NodeJS.Platform = process.platform,
  _env: NodeJS.ProcessEnv = process.env,
  home: string = homedir(),
): string {
  // Cursor uses the same per-user path on every platform.
  return join(home, '.cursor', 'mcp.json');
}

export function openCodeConfigPath(
  _platform: NodeJS.Platform = process.platform,
  env: NodeJS.ProcessEnv = process.env,
  home: string = homedir(),
): string {
  return join(env.XDG_CONFIG_HOME ?? join(home, '.config'), 'opencode', 'opencode.json');
}

function nonEmpty(value: string | null | undefined): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
