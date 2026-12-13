/**
 * Generates a throwaway PKI for infrastructure validation: a root CA that
 * issues one server certificate (SAN 127.0.0.1 + localhost), one client
 * certificate, and a second "rogue" CA whose client certificate must be
 * rejected by mTLS.
 *
 * This exists so the TLS/mTLS configuration path can be exercised on any
 * machine without `openssl` or a public CA. It is a real X.509 chain — Node's
 * TLS stack performs the verification — but the keys live on disk and are for
 * validation only. A deployment replaces these files with certificates from
 * its own CA (for example step-ca) and does not copy this generator.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import forge from 'node-forge';

export interface GeneratedPki {
  caCert: string;
  caKey: string;
  serverCert: string;
  serverKey: string;
  clientCert: string;
  clientKey: string;
  rogueCaCert: string;
  rogueClientCert: string;
  rogueClientKey: string;
}

interface Authority {
  cert: forge.pki.Certificate;
  key: forge.pki.rsa.PrivateKey;
  pem: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

export function generatePki(directory: string, options: { force?: boolean } = {}): GeneratedPki {
  mkdirSync(directory, { recursive: true });
  const path = (name: string): string => join(directory, name);
  const paths: GeneratedPki = {
    caCert: path('ca.crt'),
    caKey: path('ca.key'),
    serverCert: path('server.crt'),
    serverKey: path('server.key'),
    clientCert: path('client.crt'),
    clientKey: path('client.key'),
    rogueCaCert: path('rogue-ca.crt'),
    rogueClientCert: path('rogue-client.crt'),
    rogueClientKey: path('rogue-client.key'),
  };

  if (!options.force && Object.values(paths).every((file) => existsSync(file))) {
    return paths;
  }

  const ca = createAuthority('AEG Validation Root CA');
  const rogue = createAuthority('AEG Rogue CA');

  const server = issueLeaf(ca, {
    commonName: '127.0.0.1',
    usage: 'server',
    altNames: [{ type: 7, ip: '127.0.0.1' }, { type: 2, value: 'localhost' }],
  });
  const client = issueLeaf(ca, { commonName: 'aeg-gateway-client', usage: 'client' });
  const rogueClient = issueLeaf(rogue, { commonName: 'aeg-rogue-client', usage: 'client' });

  write(ca.pem, paths.caCert);
  write(forge.pki.privateKeyToPem(ca.key), paths.caKey);
  write(server.certPem, paths.serverCert);
  write(server.keyPem, paths.serverKey);
  write(client.certPem, paths.clientCert);
  write(client.keyPem, paths.clientKey);
  write(rogue.pem, paths.rogueCaCert);
  write(rogueClient.certPem, paths.rogueClientCert);
  write(rogueClient.keyPem, paths.rogueClientKey);

  return paths;
}

function write(content: string, file: string): void {
  writeFileSync(file, content, { encoding: 'utf8', mode: 0o600 });
}

function createAuthority(commonName: string): Authority {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = randomSerial();
  cert.validity.notBefore = new Date(Date.now() - 5 * 60 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 365 * DAY_MS);
  const subject = [{ name: 'commonName', value: commonName }];
  cert.setSubject(subject);
  cert.setIssuer(subject);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  return { cert, key: keys.privateKey, pem: forge.pki.certificateToPem(cert) };
}

function issueLeaf(
  authority: Authority,
  options: {
    commonName: string;
    usage: 'server' | 'client';
    altNames?: Array<{ type: number; ip?: string; value?: string }>;
  },
): { certPem: string; keyPem: string } {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = randomSerial();
  cert.validity.notBefore = new Date(Date.now() - 5 * 60 * 1000);
  cert.validity.notAfter = new Date(Date.now() + 90 * DAY_MS);
  cert.setSubject([{ name: 'commonName', value: options.commonName }]);
  cert.setIssuer(authority.cert.subject.attributes);
  const extensions: Parameters<forge.pki.Certificate['setExtensions']>[0] = [
    { name: 'basicConstraints', cA: false, critical: true },
    {
      name: 'keyUsage',
      digitalSignature: true,
      ...(options.usage === 'server' ? { keyEncipherment: true } : {}),
      critical: true,
    },
    { name: 'extKeyUsage', ...(options.usage === 'server' ? { serverAuth: true } : { clientAuth: true }) },
    { name: 'subjectKeyIdentifier' },
  ];
  if (options.altNames !== undefined) {
    extensions.push({ name: 'subjectAltName', altNames: options.altNames });
  }
  cert.setExtensions(extensions);
  cert.sign(authority.key, forge.md.sha256.create());
  return {
    certPem: forge.pki.certificateToPem(cert),
    keyPem: forge.pki.privateKeyToPem(keys.privateKey),
  };
}

function randomSerial(): string {
  return `0${forge.util.bytesToHex(forge.random.getBytesSync(8))}`;
}
