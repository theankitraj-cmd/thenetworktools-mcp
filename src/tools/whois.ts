import { sanitizeDomain } from '../utils/security.js';

export async function lookupWhois(domainInput: string) {
  const domain = sanitizeDomain(domainInput);

  let rdapData: any = null;
  const rdapUrls = [
    `https://rdap.org/domain/${encodeURIComponent(domain)}`,
    `https://rdap.verisign.com/com/v1/domain/${encodeURIComponent(domain)}`
  ];

  for (const url of rdapUrls) {
    try {
      const res = await fetch(url, {
        headers: {
          Accept: 'application/rdap+json',
          'User-Agent': 'TheNetworkTools-MCP/1.0'
        },
        signal: AbortSignal.timeout(8000)
      });
      if (res.ok) {
        rdapData = await res.json();
        break;
      }
    } catch {}
  }

  if (!rdapData) {
    return {
      domain,
      status: 'RDAP query timed out or registry unavailable',
      registrar: 'Unknown',
      createdDate: null,
      expiryDate: null,
      nameservers: []
    };
  }

  // Parse events (registration, expiration, last changed)
  const events: Record<string, string> = {};
  if (Array.isArray(rdapData.events)) {
    for (const ev of rdapData.events) {
      if (ev.eventAction && ev.eventDate) {
        events[ev.eventAction] = ev.eventDate;
      }
    }
  }

  // Parse Registrar entity
  let registrarName = 'Unknown';
  if (Array.isArray(rdapData.entities)) {
    for (const ent of rdapData.entities) {
      if (Array.isArray(ent.roles) && ent.roles.includes('registrar')) {
        const vcard = ent.vcardArray?.[1];
        if (Array.isArray(vcard)) {
          const fn = vcard.find((v: any) => v[0] === 'fn');
          if (fn && fn[3]) {
            registrarName = fn[3];
          }
        }
      }
    }
  }

  // Parse Nameservers
  const nameservers: string[] = [];
  if (Array.isArray(rdapData.nameservers)) {
    for (const ns of rdapData.nameservers) {
      if (ns.ldhName) nameservers.push(ns.ldhName.toLowerCase());
    }
  }

  const expiry = events.expiration || null;
  let daysRemaining: number | null = null;
  if (expiry) {
    const diff = new Date(expiry).getTime() - Date.now();
    daysRemaining = Math.max(0, Math.floor(diff / (1000 * 60 * 60 * 24)));
  }

  return {
    domain,
    registrar: registrarName,
    createdDate: events.registration || null,
    expiryDate: expiry,
    daysUntilExpiry: daysRemaining,
    lastUpdatedDate: events['last changed'] || events['last update'] || null,
    domainStatus: rdapData.status || [],
    nameservers,
    dnssec: rdapData.secureDNS?.delegationSigned ?? false
  };
}
