import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { assertSecureEndpoint } from '../util/transport.ts';

export interface SecretsProvider {
  readonly kind: 'env' | 'file' | 'http';
  get(name: string): Promise<string | undefined>;
}

/** Development default. Secrets are read from the process environment. */
export class EnvSecretsProvider implements SecretsProvider {
  readonly kind = 'env' as const;
  private readonly env: NodeJS.ProcessEnv;

  constructor(env: NodeJS.ProcessEnv) {
    this.env = env;
  }

  async get(name: string): Promise<string | undefined> {
    const value = this.env[name];
    return value === undefined || value === '' ? undefined : value;
  }
}

/**
 * File-based provider for mounted secret volumes (Docker/Kubernetes/ECS).
 * Each secret is a file named exactly like the secret key.
 */
export class FileSecretsProvider implements SecretsProvider {
  readonly kind = 'file' as const;
  private readonly directory: string;

  constructor(directory: string) {
    this.directory = directory;
  }

  async get(name: string): Promise<string | undefined> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name)) return undefined;
    for (const candidate of [name, name.toLowerCase()]) {
      try {
        const raw = await readFile(join(this.directory, candidate), 'utf8');
        const trimmed = raw.replace(/\r?\n$/, '');
        return trimmed.length === 0 ? undefined : trimmed;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
          throw new Error(`Unable to read secret ${name} from the configured secret directory.`);
        }
      }
    }
    return undefined;
  }
}

/**
 * Minimal HTTP adapter for a secrets-manager sidecar or broker. The bootstrap
 * bearer token itself must come from the environment (or a mounted file); it
 * is never placed in URLs or logs.
 */
export class HttpSecretsProvider implements SecretsProvider {
  readonly kind = 'http' as const;
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;

  constructor(baseUrl: string, token: string, timeoutMs = 5_000) {
    assertSecureEndpoint(baseUrl, 'Secrets manager URL');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token;
    this.timeoutMs = timeoutMs;
  }

  async get(name: string): Promise<string | undefined> {
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(name)) return undefined;
    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}/${encodeURIComponent(name)}`, {
        headers: { authorization: `Bearer ${this.token}`, accept: 'text/plain' },
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch {
      throw new Error(`Secrets manager request failed for ${name}.`);
    }
    if (response.status === 404) return undefined;
    if (!response.ok) throw new Error(`Secrets manager returned HTTP ${response.status} for ${name}.`);
    const value = (await response.text()).replace(/\r?\n$/, '');
    return value.length === 0 ? undefined : value;
  }
}

export function createSecretsProvider(env: NodeJS.ProcessEnv = process.env): SecretsProvider {
  const kind = (env.SECRETS_PROVIDER ?? 'env').toLowerCase();
  if (kind === 'env') return new EnvSecretsProvider(env);
  if (kind === 'file') {
    const directory = env.SECRETS_DIR;
    if (!directory) throw new Error('SECRETS_DIR is required when SECRETS_PROVIDER=file.');
    return new FileSecretsProvider(directory);
  }
  if (kind === 'http') {
    const url = env.SECRETS_HTTP_URL;
    const token = env.SECRETS_HTTP_TOKEN;
    if (!url || !/^https?:\/\//.test(url)) {
      throw new Error('SECRETS_HTTP_URL must be an http(s) URL when SECRETS_PROVIDER=http.');
    }
    if (!token || token.length < 16) {
      throw new Error('SECRETS_HTTP_TOKEN must be at least 16 characters when SECRETS_PROVIDER=http.');
    }
    return new HttpSecretsProvider(url, token);
  }
  throw new Error('SECRETS_PROVIDER must be env, file or http.');
}

export interface GatewaySecrets {
  gmailCredential: string;
  credentialPepper: string;
  credentialPepperPrevious: string | null;
  adminBootstrapToken: string | null;
  auditExportSecret: string | null;
}

export interface IssuerSecrets {
  apiToken: string;
  privateKeyPem: string | null;
  privateKeyPassphrase: string | null;
  signerUrl: string | null;
  signerToken: string | null;
}

async function required(
  provider: SecretsProvider,
  name: string,
  minimumLength: number,
): Promise<string> {
  const value = await provider.get(name);
  if (value === undefined || value.length < minimumLength) {
    // The value itself must never appear in an error or log line.
    throw new Error(`${name} must be provided by the configured secrets provider (minimum ${minimumLength} characters).`);
  }
  return value;
}

export async function loadGatewaySecrets(
  env: NodeJS.ProcessEnv = process.env,
  provider: SecretsProvider = createSecretsProvider(env),
): Promise<GatewaySecrets> {
  const gmailCredential = await required(provider, 'GMAIL_MOCK_TOKEN', 16);
  const credentialPepper = await required(provider, 'CREDENTIAL_PEPPER', 32);
  const credentialPepperPrevious = (await provider.get('CREDENTIAL_PEPPER_PREVIOUS')) ?? null;
  if (credentialPepperPrevious !== null && credentialPepperPrevious.length < 32) {
    throw new Error('CREDENTIAL_PEPPER_PREVIOUS must be at least 32 characters when set.');
  }
  const adminBootstrapToken = (await provider.get('ADMIN_BOOTSTRAP_TOKEN')) ?? null;
  if (adminBootstrapToken !== null && adminBootstrapToken.length < 32) {
    throw new Error('ADMIN_BOOTSTRAP_TOKEN must be at least 32 characters when set.');
  }
  const auditExportSecret = (await provider.get('AUDIT_EXPORT_SECRET')) ?? null;
  if (auditExportSecret !== null && auditExportSecret.length < 32) {
    throw new Error('AUDIT_EXPORT_SECRET must be at least 32 characters when set.');
  }
  return {
    gmailCredential,
    credentialPepper,
    credentialPepperPrevious,
    adminBootstrapToken,
    auditExportSecret,
  };
}

export async function loadIssuerSecrets(
  env: NodeJS.ProcessEnv = process.env,
  provider: SecretsProvider = createSecretsProvider(env),
): Promise<IssuerSecrets> {
  const apiToken = await required(provider, 'ISSUER_API_TOKEN', 32);
  const privateKeyPem = (await provider.get('ISSUER_PRIVATE_KEY')) ?? null;
  const privateKeyPassphrase = (await provider.get('ISSUER_PRIVATE_KEY_PASSPHRASE')) ?? null;
  const signerUrl = (await provider.get('ISSUER_SIGNER_URL')) ?? null;
  const signerToken = (await provider.get('ISSUER_SIGNER_TOKEN')) ?? null;
  if (signerUrl !== null && signerToken === null) {
    throw new Error('ISSUER_SIGNER_TOKEN is required when ISSUER_SIGNER_URL is set.');
  }
  if (signerToken !== null && signerToken.length < 16) {
    throw new Error('ISSUER_SIGNER_TOKEN must be at least 16 characters when set.');
  }
  return { apiToken, privateKeyPem, privateKeyPassphrase, signerUrl, signerToken };
}
