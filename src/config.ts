import { readFileSync } from 'node:fs';
import { assertSecureEndpoint } from './util/transport.ts';
import { isValidIpRule } from './security/ip.ts';

export type AppEnv = 'development' | 'test' | 'production';
export type RateLimitBackend = 'memory' | 'database';

export interface TlsConfig {
  certPath: string;
  keyPath: string;
  caPath: string | null;
  requireClientCertificate: boolean;
}

export interface GatewaySecretsInput {
  gmailCredential: string;
  credentialPepper: string;
  credentialPepperPrevious: string | null;
  adminBootstrapToken: string | null;
  auditExportSecret: string | null;
}

export interface GatewayConfig {
  host: string;
  port: number;
  appEnv: AppEnv;
  production: boolean;
  gmailMockUrl: string;
  gmailCredential: string;
  credentialPepper: string;
  credentialPepperPrevious: string | null;
  agentRegistryPath: string;
  integrationsPath: string;
  databaseUrl: string | null;
  pgliteDataDir: string;
  adminBootstrapToken: string | null;
  adminBootstrapScopes: string[];
  adminBootstrapOrgId: string | null;
  adminBootstrapExpiresInSeconds: number;
  adminRateLimitPerMinute: number;
  adminAuthFailureLimitPerMinute: number;
  rateLimitBackend: RateLimitBackend;
  agentAuthFailureLimitPerMinute: number;
  requireSignedAgentAuth: boolean;
  requireCredentialExpiry: boolean;
  defaultCredentialTtlSeconds: number;
  maxBodyBytes: number;
  downstreamTimeoutMs: number;
  tls: TlsConfig | null;
  trustProxyTlsTermination: boolean;
  trustedProxyCidrs: string[];
  nonceRetentionHours: number;
  operationRetentionDays: number;
  rateLimitRetentionMinutes: number;
  approvalRetentionDays: number;
  retentionIntervalSeconds: number;
  reconcileMinAgeSeconds: number;
  requireSupervisedTask?: boolean;
  approvalTtlSeconds?: number;
  auditExportUrl: string | null;
  auditExportSecret: string | null;
  /** Ed25519 key used to sign decisions; one of PEM or path in production. */
  decisionSigningKeyPem: string | null;
  decisionSigningKeyPath: string | null;
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  secrets?: GatewaySecretsInput,
): GatewayConfig {
  if (env.ADMIN_KEY !== undefined && env.ADMIN_KEY !== '') {
    throw new Error(
      'ADMIN_KEY is no longer supported. Use a scoped administrator credential via ADMIN_BOOTSTRAP_TOKEN.',
    );
  }

  const appEnv = parseAppEnv(env.APP_ENV ?? env.NODE_ENV);
  const production = appEnv === 'production';

  const gmailCredential = secrets?.gmailCredential ?? env.GMAIL_MOCK_TOKEN;
  if (!gmailCredential || gmailCredential.length < 16) {
    throw new Error('GMAIL_MOCK_TOKEN must be set to a secret of at least 16 characters. Refusing to start.');
  }

  const credentialPepper = secrets?.credentialPepper ?? env.CREDENTIAL_PEPPER;
  if (!credentialPepper || credentialPepper.length < 32) {
    throw new Error('CREDENTIAL_PEPPER must be set to a secret of at least 32 characters. Refusing to start.');
  }

  const credentialPepperPrevious =
    secrets !== undefined ? secrets.credentialPepperPrevious : (env.CREDENTIAL_PEPPER_PREVIOUS ?? null);
  if (credentialPepperPrevious !== null && credentialPepperPrevious.length < 32) {
    throw new Error('CREDENTIAL_PEPPER_PREVIOUS must be at least 32 characters when set.');
  }
  if (credentialPepperPrevious !== null && credentialPepperPrevious === credentialPepper) {
    throw new Error('CREDENTIAL_PEPPER_PREVIOUS must differ from CREDENTIAL_PEPPER.');
  }

  const adminBootstrapToken =
    secrets !== undefined ? secrets.adminBootstrapToken : (env.ADMIN_BOOTSTRAP_TOKEN ?? null);
  if (adminBootstrapToken !== null && adminBootstrapToken.length < 32) {
    throw new Error('ADMIN_BOOTSTRAP_TOKEN must be at least 32 characters when set.');
  }
  if (adminBootstrapToken !== null && !/^adm_[0-9a-f-]{36}_[A-Za-z0-9_-]{32,128}$/i.test(adminBootstrapToken)) {
    throw new Error('ADMIN_BOOTSTRAP_TOKEN must use the adm_<uuid>_<secret> format.');
  }

  const adminBootstrapExpiresInSeconds = intEnv(
    env.ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS,
    production ? 3_600 : 24 * 60 * 60,
    'ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS',
  );
  if (adminBootstrapExpiresInSeconds <= 0 || adminBootstrapExpiresInSeconds > 7 * 24 * 60 * 60) {
    throw new Error('ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS must be between 1 second and 7 days.');
  }

  const requireCredentialExpiry = boolEnv(env.REQUIRE_CREDENTIAL_EXPIRY, true);
  if (production && !requireCredentialExpiry) {
    throw new Error('REQUIRE_CREDENTIAL_EXPIRY cannot be disabled in production.');
  }

  const requireSignedAgentAuth = boolEnv(env.AGENT_AUTH_REQUIRE_SIGNED, production);
  if (production && !requireSignedAgentAuth) {
    throw new Error('AGENT_AUTH_REQUIRE_SIGNED cannot be disabled in production.');
  }

  const tls = parseTls(env);
  const trustProxyTlsTermination = boolEnv(env.TRUST_PROXY_TLS_TERMINATION, false);
  const trustedProxyCidrs = parseCidrList(env.TRUSTED_PROXY_CIDRS, 'TRUSTED_PROXY_CIDRS');
  if (production && trustProxyTlsTermination && trustedProxyCidrs.length === 0) {
    throw new Error(
      'TRUSTED_PROXY_CIDRS is required in production when TRUST_PROXY_TLS_TERMINATION=true; forwarded headers are only trusted from configured proxies.',
    );
  }
  const host = env.GATEWAY_HOST ?? '127.0.0.1';
  const gmailMockUrl = env.GMAIL_MOCK_URL ?? 'http://127.0.0.1:4101';
  const agentAuthFailureLimitPerMinute = intEnv(
    env.AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE,
    60,
    'AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE',
  );

  if (production) {
    if (!env.DATABASE_URL) {
      throw new Error('DATABASE_URL is required in production. Embedded PGlite is for local development and tests.');
    }
    if ((env.SECRETS_PROVIDER ?? 'env').toLowerCase() === 'env') {
      throw new Error('SECRETS_PROVIDER=env is not allowed in production. Use file or http.');
    }
    assertSecureEndpoint(gmailMockUrl, 'GMAIL_MOCK_URL');
    if (tls === null && !trustProxyTlsTermination) {
      throw new Error(
        'Production requires TLS_CERT_PATH/TLS_KEY_PATH or TRUST_PROXY_TLS_TERMINATION=true behind a trusted proxy.',
      );
    }
    if (tls === null && !isPrivateBindAddress(host)) {
      throw new Error(
        'When TLS is terminated by a proxy, GATEWAY_HOST must bind to loopback or a private address.',
      );
    }
    if (adminBootstrapToken !== null && adminBootstrapExpiresInSeconds > 3_600) {
      throw new Error('ADMIN_BOOTSTRAP_EXPIRES_IN_SECONDS must not exceed 1 hour in production.');
    }
    if (agentAuthFailureLimitPerMinute <= 0) {
      throw new Error(
        'AGENT_AUTH_FAILURE_LIMIT_PER_MINUTE must be positive in production so credential guessing cannot write unbounded audit rows.',
      );
    }
  }

  const rateLimitBackend = parseRateLimitBackend(env.RATE_LIMIT_BACKEND, production);
  if (production && rateLimitBackend === 'memory') {
    throw new Error('RATE_LIMIT_BACKEND=memory is not allowed in production because it is not shared across replicas.');
  }

  const auditExportUrl = env.AUDIT_EXPORT_URL ?? null;  if (auditExportUrl !== null && !/^https:\/\//.test(auditExportUrl)) {
    throw new Error('AUDIT_EXPORT_URL must be an https URL.');
  }
  const auditExportSecret =
    secrets !== undefined ? secrets.auditExportSecret : (env.AUDIT_EXPORT_SECRET ?? null);
  if (auditExportSecret !== null && auditExportSecret.length < 32) {
    throw new Error('AUDIT_EXPORT_SECRET must be at least 32 characters when set.');
  }
  if (auditExportUrl !== null && auditExportSecret === null) {
    throw new Error('AUDIT_EXPORT_SECRET is required when AUDIT_EXPORT_URL is set.');
  }

  const decisionSigningKeyPem =
    env.DECISION_SIGNING_KEY_PEM === undefined || env.DECISION_SIGNING_KEY_PEM === ''
      ? null
      : env.DECISION_SIGNING_KEY_PEM.replace(/\\n/g, '\n');
  const decisionSigningKeyPath =
    env.DECISION_SIGNING_KEY_PATH === undefined || env.DECISION_SIGNING_KEY_PATH === ''
      ? null
      : env.DECISION_SIGNING_KEY_PATH;
  if (decisionSigningKeyPem !== null && decisionSigningKeyPath !== null) {
    throw new Error('Set either DECISION_SIGNING_KEY_PEM or DECISION_SIGNING_KEY_PATH, not both.');
  }
  if (production && decisionSigningKeyPem === null && decisionSigningKeyPath === null) {
    throw new Error(
      'Production requires DECISION_SIGNING_KEY_PATH or DECISION_SIGNING_KEY_PEM so SDKs can verify signed decisions.',
    );
  }

  const defaultCredentialTtlSeconds = intEnv(
    env.DEFAULT_CREDENTIAL_TTL_SECONDS,
    90 * 24 * 60 * 60,
    'DEFAULT_CREDENTIAL_TTL_SECONDS',
  );
  if (requireCredentialExpiry && defaultCredentialTtlSeconds <= 0) {
    throw new Error('DEFAULT_CREDENTIAL_TTL_SECONDS must be positive when credential expiry is required.');
  }
  if (defaultCredentialTtlSeconds > 365 * 24 * 60 * 60) {
    throw new Error('DEFAULT_CREDENTIAL_TTL_SECONDS must not exceed 365 days.');
  }

  const approvalTtlSeconds = intEnv(env.APPROVAL_TTL_SECONDS, 900, 'APPROVAL_TTL_SECONDS');
  if (approvalTtlSeconds < 30 || approvalTtlSeconds > 24 * 60 * 60) {
    throw new Error('APPROVAL_TTL_SECONDS must be between 30 seconds and 24 hours.');
  }

  const approvalRetentionDays = intEnv(env.APPROVAL_RETENTION_DAYS, 30, 'APPROVAL_RETENTION_DAYS');
  if (approvalRetentionDays < 1 || approvalRetentionDays > 3650) {
    throw new Error('APPROVAL_RETENTION_DAYS must be between 1 and 3650 days.');
  }

  return {
    host,
    port: intEnv(env.GATEWAY_PORT, 4100, 'GATEWAY_PORT'),
    appEnv,
    production,
    gmailMockUrl,
    gmailCredential,
    credentialPepper,
    credentialPepperPrevious,
    agentRegistryPath: env.AGENT_REGISTRY_PATH ?? './config/agents.json',
    integrationsPath: env.INTEGRATIONS_PATH ?? './config/integrations.json',
    databaseUrl: env.DATABASE_URL ?? null,
    pgliteDataDir: env.PGLITE_DATA_DIR ?? './.data/pglite',
    adminBootstrapToken,
    adminBootstrapScopes: parseScopes(env.ADMIN_BOOTSTRAP_SCOPES ?? '*'),
    adminBootstrapOrgId: env.ADMIN_BOOTSTRAP_ORG_ID ?? null,
    adminBootstrapExpiresInSeconds,
    adminRateLimitPerMinute: intEnv(env.ADMIN_RATE_LIMIT_PER_MINUTE, 120, 'ADMIN_RATE_LIMIT_PER_MINUTE'),
    adminAuthFailureLimitPerMinute: intEnv(
      env.ADMIN_AUTH_FAILURE_LIMIT_PER_MINUTE,
      10,
      'ADMIN_AUTH_FAILURE_LIMIT_PER_MINUTE',
    ),
    rateLimitBackend,
    agentAuthFailureLimitPerMinute,
    requireSignedAgentAuth,
    requireCredentialExpiry,
    defaultCredentialTtlSeconds,
    maxBodyBytes: intEnv(env.MAX_BODY_BYTES, 65_536, 'MAX_BODY_BYTES'),
    downstreamTimeoutMs: intEnv(env.DOWNSTREAM_TIMEOUT_MS, 5_000, 'DOWNSTREAM_TIMEOUT_MS'),
    tls,
    trustProxyTlsTermination,
    trustedProxyCidrs,
    nonceRetentionHours: intEnv(env.NONCE_RETENTION_HOURS, 24, 'NONCE_RETENTION_HOURS'),
    operationRetentionDays: intEnv(env.OPERATION_RETENTION_DAYS, 90, 'OPERATION_RETENTION_DAYS'),
    rateLimitRetentionMinutes: intEnv(env.RATE_LIMIT_RETENTION_MINUTES, 60, 'RATE_LIMIT_RETENTION_MINUTES'),
    approvalRetentionDays,
    retentionIntervalSeconds: intEnv(
      env.RETENTION_INTERVAL_SECONDS,
      production ? 3_600 : 0,
      'RETENTION_INTERVAL_SECONDS',
    ),
    reconcileMinAgeSeconds: intEnv(env.RECONCILE_MIN_AGE_SECONDS, 60, 'RECONCILE_MIN_AGE_SECONDS'),
    requireSupervisedTask: boolEnv(env.REQUIRE_SUPERVISED_TASK, false),
    approvalTtlSeconds,
    auditExportUrl,
    auditExportSecret,
    decisionSigningKeyPem,
    decisionSigningKeyPath,
  };
}

function parseAppEnv(raw: string | undefined): AppEnv {
  const value = (raw ?? 'development').toLowerCase();
  if (value === 'development' || value === 'test' || value === 'production') return value;
  throw new Error('APP_ENV must be development, test or production.');
}

function parseRateLimitBackend(raw: string | undefined, production: boolean): RateLimitBackend {
  const value = (raw ?? (production ? 'database' : 'memory')).toLowerCase();
  if (value === 'memory' || value === 'database') return value;
  throw new Error('RATE_LIMIT_BACKEND must be memory or database.');
}

function parseTls(env: NodeJS.ProcessEnv): TlsConfig | null {
  const certPath = env.TLS_CERT_PATH;
  const keyPath = env.TLS_KEY_PATH;
  if (!certPath && !keyPath) {
    if (boolEnv(env.MTLS_REQUIRED, false)) {
      throw new Error('MTLS_REQUIRED requires TLS_CERT_PATH and TLS_KEY_PATH.');
    }
    return null;
  }
  if (!certPath || !keyPath) {
    throw new Error('TLS_CERT_PATH and TLS_KEY_PATH must be provided together.');
  }
  const requireClientCertificate = boolEnv(env.MTLS_REQUIRED, false);
  const caPath = env.TLS_CA_PATH ?? null;
  if (requireClientCertificate && !caPath) {
    throw new Error('MTLS_REQUIRED requires TLS_CA_PATH.');
  }
  for (const path of [certPath, keyPath, ...(caPath ? [caPath] : [])]) {
    try {
      readFileSync(path);
    } catch {
      throw new Error(`TLS file is not readable: ${path}`);
    }
  }
  return { certPath, keyPath, caPath, requireClientCertificate };
}

function isPrivateBindAddress(host: string): boolean {
  const value = host.toLowerCase().replace(/^\[|\]$/g, '');
  return (
    value === '127.0.0.1' ||
    value === '::1' ||
    value === 'localhost' ||
    value.startsWith('127.') ||
    value.startsWith('10.') ||
    value.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(value) ||
    /^f[cd][0-9a-f]{0,2}:/.test(value) ||
    /^fe[89ab][0-9a-f]:/.test(value)
  );
}

function parseCidrList(raw: string | undefined, name: string): string[] {
  if (raw === undefined || raw.trim() === '') return [];
  const entries = raw
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  for (const entry of entries) {
    if (!isValidIpRule(entry)) {
      throw new Error(`${name} contains an invalid IP address or CIDR range: ${entry}`);
    }
  }
  return entries;
}

function intEnv(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 0) throw new Error(`${name} must be a non-negative integer.`);
  return value;
}

function boolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw === '') return fallback;
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  throw new Error(`Expected a boolean value, received an invalid value for a boolean environment variable.`);
}

function parseScopes(raw: string): string[] {
  const scopes = raw
    .split(',')
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  if (scopes.length === 0) throw new Error('ADMIN_BOOTSTRAP_SCOPES must contain at least one scope.');
  return scopes;
}

export function readJsonFile(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`Failed to read/parse ${path}: ${(error as Error).message}`);
  }
}
