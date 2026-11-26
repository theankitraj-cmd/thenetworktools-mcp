/**
 * Security and sanitization utilities for The Network Tools MCP Server
 */

export function isReservedOrPrivateHost(host: string): boolean {
  const h = host.toLowerCase().trim();
  if (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h.endsWith('.internal') ||
    h.endsWith('.local') ||
    h.endsWith('.lan') ||
    h.endsWith('.arpa')
  ) {
    return true;
  }

  // IPv4 checks
  const ipv4Match = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const [_, o1, o2] = ipv4Match.map(Number);
    if (o1 === 127) return true; // Loopback
    if (o1 === 10) return true; // Class A private (10.0.0.0/8)
    if (o1 === 169 && o2 === 254) return true; // Link-local / Cloud metadata (169.254.0.0/16)
    if (o1 === 192 && o2 === 168) return true; // Class C private (192.168.0.0/16)
    if (o1 === 172 && o2 >= 16 && o2 <= 31) return true; // Class B private (172.16.0.0/12)
    if (o1 === 0) return true; // 0.0.0.0/8
    if (o1 === 255) return true; // 255.255.255.255 broadcast
  }

  // IPv6 checks
  if (h === '::1' || h === '0:0:0:0:0:0:0:1' || h.startsWith('fe80:') || h.startsWith('fc00:') || h.startsWith('fd00:')) {
    return true;
  }

  return false;
}

export function sanitizeDomain(input: string): string {
  let cleaned = String(input || '').trim().toLowerCase();
  
  // Strip protocol and path if passed
  try {
    if (cleaned.startsWith('http://') || cleaned.startsWith('https://')) {
      const u = new URL(cleaned);
      cleaned = u.hostname;
    }
  } catch {}

  cleaned = cleaned.replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');

  if (!cleaned) {
    throw new Error('Target domain or host cannot be empty.');
  }

  if (isReservedOrPrivateHost(cleaned)) {
    throw new Error(`Target "${cleaned}" is a private or local network address and cannot be queried.`);
  }

  return cleaned;
}

export function sanitizeIp(input: string): string {
  const ip = String(input || '').trim();
  const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
  const isV6 = /^[a-fA-F0-9:]+$/.test(ip) && ip.includes(':');

  if (!isV4 && !isV6) {
    throw new Error(`Invalid IPv4 or IPv6 address format: "${input}"`);
  }

  if (isReservedOrPrivateHost(ip)) {
    throw new Error(`IP address "${ip}" is reserved or private.`);
  }

  return ip;
}
