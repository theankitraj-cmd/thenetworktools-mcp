import { sanitizeDomain } from '../utils/security.js';

interface DnsRecord {
  type: string;
  name: string;
  data: string;
  TTL: number;
}

async function queryDoh(name: string, type: string): Promise<DnsRecord[]> {
  const providers = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`
  ];

  for (const url of providers) {
    try {
      const res = await fetch(url, {
        headers: { Accept: 'application/dns-json' },
        signal: AbortSignal.timeout(6000)
      });
      if (!res.ok) continue;
      const data: any = await res.json();
      if (Array.isArray(data.Answer)) {
        return data.Answer.map((a: any) => ({
          type,
          name: a.name,
          data: String(a.data).replace(/^"|"$/g, ''),
          TTL: a.TTL
        }));
      }
      return [];
    } catch {}
  }
  return [];
}

export async function lookupDns(domainInput: string, recordType: string = 'ALL') {
  const domain = sanitizeDomain(domainInput);
  const rType = recordType.toUpperCase();

  const typesToQuery =
    rType === 'ALL'
      ? ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA']
      : [rType];

  const results: Record<string, any[]> = {};

  await Promise.all(
    typesToQuery.map(async (t) => {
      const answers = await queryDoh(domain, t);
      if (t === 'MX') {
        results[t] = answers.map((a) => {
          const parts = a.data.split(' ');
          return {
            priority: parseInt(parts[0] || '0', 10),
            exchange: parts[1] || a.data,
            ttl: a.TTL
          };
        }).sort((x, y) => x.priority - y.priority);
      } else {
        results[t] = answers.map((a) => ({ data: a.data, ttl: a.TTL }));
      }
    })
  );

  return {
    domain,
    queriedAt: new Date().toISOString(),
    recordType: rType,
    records: results
  };
}
