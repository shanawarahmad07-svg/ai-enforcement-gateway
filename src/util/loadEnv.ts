import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

/**
 * Loads .env if present. Existing environment variables take precedence, which
 * is the behaviour of Node's loadEnvFile. Keeps `npm run ...` free of noisy
 * "file not found" warnings while still supporting a local .env file.
 */
export function loadLocalEnv(): void {
  const path = resolve(process.cwd(), '.env');
  if (existsSync(path)) process.loadEnvFile(path);
}
