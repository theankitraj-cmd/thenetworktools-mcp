import tls from 'node:tls';
import { sanitizeDomain } from '../utils/security.js';

export async function inspectSsl(domainInput: string, port: number = 443) {
  const domain = sanitizeDomain(domainInput);

  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: domain,
        port,
        servername: domain,
        timeout: 8000,
        rejectUnauthorized: false // Allow inspection of expired or self-signed certs too
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();

          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            return resolve({
              domain,
              port,
              hasCertificate: false,
              error: 'No peer certificate returned'
            });
          }

          const validFrom = cert.valid_from ? new Date(cert.valid_from).toISOString() : null;
          const validTo = cert.valid_to ? new Date(cert.valid_to).toISOString() : null;
          const now = Date.now();
          const expiryTime = validTo ? new Date(validTo).getTime() : 0;
          const daysRemaining = Math.floor((expiryTime - now) / (1000 * 60 * 60 * 24));

          const sans = cert.subjectaltname
            ? cert.subjectaltname.split(', ').map((s: string) => s.replace(/^DNS:/, ''))
            : [];

          socket.end();

          resolve({
            domain,
            port,
            isValid: authorized,
            authorizationError: authError || null,
            isExpired: daysRemaining <= 0,
            daysUntilExpiry: daysRemaining,
            validFrom,
            validTo,
            subject: {
              commonName: cert.subject?.CN || null,
              organization: cert.subject?.O || null,
              country: cert.subject?.C || null
            },
            issuer: {
              commonName: cert.issuer?.CN || null,
              organization: cert.issuer?.O || null,
              country: cert.issuer?.C || null
            },
            protocol,
            cipher: cipher?.name || null,
            subjectAltNames: sans,
            serialNumber: cert.serialNumber || null,
            fingerprint256: cert.fingerprint256 || null
          });
        } catch (err: any) {
          socket.destroy();
          resolve({
            domain,
            port,
            error: `Failed to parse TLS certificate: ${err?.message || err}`
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ domain, port, error: 'Connection timed out after 8 seconds' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({ domain, port, error: `TLS connection failed: ${err.message}` });
    });
  });
}
