import net from 'node:net';
import { sanitizeDomain } from '../utils/security.js';

const DEFAULT_PORTS = [21, 22, 25, 53, 80, 443, 3306, 5432, 8080, 8443];

function checkPort(host: string, port: number, timeoutMs = 2500): Promise<{ port: number; status: 'OPEN' | 'CLOSED' | 'TIMEOUT' }> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status: 'OPEN' | 'CLOSED' | 'TIMEOUT' = 'CLOSED';

    socket.setTimeout(timeoutMs);

    socket.on('connect', () => {
      status = 'OPEN';
      socket.destroy();
      resolve({ port, status });
    });

    socket.on('timeout', () => {
      status = 'TIMEOUT';
      socket.destroy();
      resolve({ port, status });
    });

    socket.on('error', () => {
      status = 'CLOSED';
      socket.destroy();
      resolve({ port, status });
    });

    socket.connect(port, host);
  });
}

export async function scanPorts(hostInput: string, portsToScan?: number[]) {
  const host = sanitizeDomain(hostInput);
  const ports = portsToScan && portsToScan.length > 0 ? portsToScan.slice(0, 20) : DEFAULT_PORTS;

  const results = await Promise.all(ports.map((p) => checkPort(host, p)));
  const openPorts = results.filter((r) => r.status === 'OPEN').map((r) => r.port);

  return {
    host,
    scannedPorts: ports,
    openPorts,
    summary: `${openPorts.length} of ${ports.length} ports open`,
    details: results
  };
}
