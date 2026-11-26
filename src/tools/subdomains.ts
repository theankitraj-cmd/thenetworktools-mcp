import { sanitizeDomain } from '../utils/security.js';

export async function scanSubdomains(domainInput: string) {
  const domain = sanitizeDomain(domainInput);
  const subdomains = new Set<string>();

  // 1. CertSpotter
  try {
    const res = await fetch(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`, {
      signal: AbortSignal.timeout(6000)
    });
    if (res.ok) {
      const data: any = await res.json();
      if (Array.isArray(data)) {
        for (const entry of data) {
          if (Array.isArray(entry.dns_names)) {
            for (const name of entry.dns_names) {
              const clean = String(name).trim().toLowerCase();
              if (!clean.includes('*') && (clean === domain || clean.endsWith('.' + domain))) {
                subdomains.add(clean);
              }
            }
          }
        }
      }
    }
  } catch {}

  // 2. HackerTarget fallback or supplement
  try {
    const res = await fetch(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(domain)}`, {
      signal: AbortSignal.timeout(6000)
    });
    if (res.ok) {
      const text = await res.text();
      const lines = text.split('\n');
      for (const line of lines) {
        const parts = line.split(',');
        if (parts[0]) {
          const sub = parts[0].trim().toLowerCase();
          if (sub === domain || sub.endsWith('.' + domain)) {
            subdomains.add(sub);
          }
        }
      }
    }
  } catch {}

  const list = Array.from(subdomains).sort();

  return {
    domain,
    count: list.length,
    subdomains: list.slice(0, 100) // Return top 100 discovered
  };
}
