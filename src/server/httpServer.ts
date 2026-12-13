import { createServer as createHttpServer, type RequestListener } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { readFileSync } from 'node:fs';
import type { GatewayConfig } from '../config.ts';

export type GatewayServer =
  | ReturnType<typeof createHttpServer>
  | ReturnType<typeof createHttpsServer>;

/**
 * Builds the HTTP or HTTPS listener from configuration. mTLS is enforced by
 * Node's TLS stack: a request without a certificate trusted by TLS_CA_PATH is
 * rejected before any application code runs.
 */
export function createGatewayHttpServer(config: GatewayConfig, handler: RequestListener): GatewayServer {
  if (config.tls === null) {
    return createHttpServer(handler);
  }
  const tls = config.tls;
  return createHttpsServer(
    {
      key: readFileSync(tls.keyPath),
      cert: readFileSync(tls.certPath),
      ...(tls.caPath === null ? {} : { ca: readFileSync(tls.caPath) }),
      requestCert: tls.requireClientCertificate,
      rejectUnauthorized: tls.requireClientCertificate,
      minVersion: 'TLSv1.2',
    },
    handler,
  );
}
