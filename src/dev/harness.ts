import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

export const PROJECT_ROOT = fileURLToPath(new URL('../../', import.meta.url));

export interface ChildHandle {
  port: number;
  url: string;
  stop: () => Promise<void>;
  killNow: () => void;
  logs: () => string;
}

/** Starts a real Node entrypoint as a child process and waits for its listen line. */
export async function startNodeScript(
  scriptRelativePath: string,
  env: Record<string, string>,
): Promise<ChildHandle> {
  const child: ChildProcessWithoutNullStreams = spawn(process.execPath, [scriptRelativePath], {
    cwd: PROJECT_ROOT,
    env: { ...process.env, ...env },
    stdio: ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
  });

  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  // Keep capturing output after startup so logs() reflects runtime warnings.
  child.stdout.on('data', (chunk: string) => {
    stdout += chunk;
  });
  child.stderr.on('data', (chunk: string) => {
    stderr += chunk;
  });

  const port = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`Timed out waiting for ${scriptRelativePath} to listen.\n${stdout}\n${stderr}`));
    }, 120_000);

    const onData = (): void => {
      const match = /(?:GATEWAY|GMAIL_MOCK)_LISTENING (\d+)/.exec(stdout);
      if (match?.[1]) {
        cleanup();
        resolve(Number(match[1]));
      }
    };
    const onExit = (code: number | null): void => {
      cleanup();
      reject(new Error(`${scriptRelativePath} exited before listening (code ${code}).\n${stdout}\n${stderr}`));
    };
    const cleanup = (): void => {
      clearTimeout(timer);
      child.stdout.off('data', onData);
      child.off('exit', onExit);
    };

    child.stdout.on('data', onData);
    child.once('exit', onExit);
  });

  let stopped = false;
  const stop = async (): Promise<void> => {
    if (stopped || child.exitCode !== null) {
      stopped = true;
      return;
    }
    stopped = true;
    try {
      child.stdin.write('shutdown\n');
    } catch {
      // stdin may already be closed.
    }
    const exited = await Promise.race([
      once(child, 'exit').then(() => true),
      delay(8_000).then(() => false),
    ]);
    if (!exited && child.exitCode === null) child.kill();
  };

  return {
    port,
    url: `http://127.0.0.1:${port}`,
    stop,
    killNow: () => {
      if (child.exitCode === null) child.kill();
      stopped = true;
    },
    logs: () => `${stdout}\n${stderr}`,
  };
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
