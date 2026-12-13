import { loadConfig } from './config.ts';
import { readFileSync } from 'node:fs';
import { loadAgentBootstrap } from './agents/registry.ts';
import { createDatabase } from './db/database.ts';
import { SqlAuditStore } from './audit/store.ts';
import { SqlAdminAuditStore } from './audit/adminStore.ts';
import { PermissionStore } from './permissions/store.ts';
import { OperationStore } from './idempotency/operations.ts';
import { SupervisionStore } from './supervision/store.ts';
import { ApprovalStore } from './approvals/store.ts';
import { GmailClient } from './downstream/gmailClient.ts';
import { EnforcementService } from './enforcement/service.ts';
import { ReconciliationService } from './reconciliation/service.ts';
import { IssuerKeyStore } from './permissions/keyring.ts';
import { AgentStore } from './identity/agentStore.ts';
import { AdminStore } from './identity/adminStore.ts';
import { NonceStore } from './identity/nonces.ts';
import { createRateLimiter } from './security/rateLimit.ts';
import { loadGatewaySecrets } from './security/secrets.ts';
import { loadIntegrations } from './coverage/registry.ts';
import { createGatewayToolManifest } from './tools/sendEmail.ts';
import { createGatewayHandler } from './gateway.ts';
import { createGatewayHttpServer } from './server/httpServer.ts';
import { runRetention } from './maintenance/retention.ts';
import { applySecurityHeaders, sendJson } from './util/http.ts';
import { isSecureRequest } from './security/requestTransport.ts';
import { loadLocalEnv } from './util/loadEnv.ts';
import { createDecisionSigner } from './security/decisionSigning.ts';

loadLocalEnv();

async function main(): Promise<void> {
  const secrets = await loadGatewaySecrets();
  const config = loadConfig(process.env, secrets);
  const integrations = loadIntegrations(config.integrationsPath);
  const tools = createGatewayToolManifest();
  const db = await createDatabase(config);

  const issuerKeys = new IssuerKeyStore(db);
  await issuerKeys.bootstrapFromEnv();
  if ((await issuerKeys.count()) === 0) {
    throw new Error(
      'No trusted issuer keys are configured. Provide PERMISSION_PUBLIC_KEYS(_PATH) or register a key through the admin API.',
    );
  }

  const agents = new AgentStore(db, config.credentialPepper, config.credentialPepperPrevious);
  await agents.bootstrap(loadAgentBootstrap(config.agentRegistryPath), {
    defaultExpiresInSeconds: config.defaultCredentialTtlSeconds,
  });

  const admins = new AdminStore(db, config.credentialPepper, config.credentialPepperPrevious);
  if (config.adminBootstrapToken !== null) {
    await admins.bootstrap(config.adminBootstrapToken, config.adminBootstrapScopes, {
      orgId: config.adminBootstrapOrgId,
      expiresInSeconds: config.adminBootstrapExpiresInSeconds,
    });
  }

  const audit = new SqlAuditStore(db);
  const adminAudit = new SqlAdminAuditStore(db);
  const permissions = new PermissionStore(db);
  const operations = new OperationStore(db);
  const nonces = new NonceStore(db);
  const rateLimiter = createRateLimiter(config.rateLimitBackend, db);
  const gmail = new GmailClient(config.gmailMockUrl, config.gmailCredential, config.downstreamTimeoutMs);
  const supervision = new SupervisionStore(db);
  const approvals = new ApprovalStore(db);
  const service = new EnforcementService({
    config,
    audit,
    permissions,
    operations,
    gmail,
    issuerKeys,
    supervision,
    approvals,
    isCredentialActive: (agent) => agents.isCredentialActive(agent.credential_id),
  });
  const reconciliation = new ReconciliationService({ audit, operations, gmail });

  const decisionSigningKeyPem =
    config.decisionSigningKeyPem ??
    (config.decisionSigningKeyPath ? readFileSync(config.decisionSigningKeyPath, 'utf8') : null);
  const decisionSigner = decisionSigningKeyPem ? createDecisionSigner(decisionSigningKeyPem) : undefined;

  const handler = createGatewayHandler({
    config,
    agents,
    admins,
    audit,
    adminAudit,
    reconciliation,
    db,
    service,
    permissions,
    operations,
    integrations,
    issuerKeys,
    nonces,
    rateLimiter,
    supervision,
    approvals,
    decisionSigner,
    tools,
  });

  const server = createGatewayHttpServer(config, (req, res) => {
    handler(req, res).catch((error: unknown) => {
      console.error(JSON.stringify({ level: 'error', message: 'unhandled request error', error: String(error) }));
      if (!res.headersSent) {
        applySecurityHeaders(res, { hsts: isSecureRequest(req, config) });
        sendJson(res, 500, { error: 'INTERNAL_ERROR' });
      } else if (!res.writableEnded) {
        res.destroy();
      }
    });
  });

  server.headersTimeout = 5_000;
  server.requestTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, config.host, () => resolve());
  });

  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : config.port;
  console.log(`GATEWAY_LISTENING ${port}`);

  let retentionTimer: NodeJS.Timeout | null = null;
  if (config.retentionIntervalSeconds > 0) {
    retentionTimer = setInterval(() => {
      runRetention(db, config)
        .then((report) => {
          console.log(JSON.stringify({ level: 'info', message: 'retention completed', ...report }));
        })
        .catch((error: unknown) => {
          console.error(JSON.stringify({ level: 'error', message: 'retention failed', error: String(error) }));
        });
    }, config.retentionIntervalSeconds * 1_000);
    retentionTimer.unref();
  }

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(JSON.stringify({ level: 'info', message: 'shutting down', signal }));
    if (retentionTimer !== null) clearInterval(retentionTimer);
    const force = setTimeout(() => process.exit(1), 8_000);
    force.unref();
    server.close(() => {
      db.close()
        .catch((error: unknown) => console.error(String(error)))
        .finally(() => process.exit(0));
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  // Test/dev-only graceful shutdown channel. Disabled unless explicitly enabled.
  if (process.env.GATEWAY_DEV_CONTROL === '1') {
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
      if (chunk.includes('shutdown')) shutdown('dev-control');
    });
    process.stdin.resume();
  }
}

main().catch((error: unknown) => {
  console.error(JSON.stringify({ level: 'error', message: 'gateway failed to start', error: String(error) }));
  process.exit(1);
});
