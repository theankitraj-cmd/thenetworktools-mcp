import dns from 'node:dns/promises';
import { sanitizeDomain } from '../utils/security.js';

const DNSBL_PROVIDERS = [
  { name: 'Spamhaus ZEN', host: 'zen.spamhaus.org' },
  { name: 'Barracuda BRBL', host: 'b.barracudacentral.org' },
  { name: 'SpamCop', host: 'bl.spamcop.net' },
  { name: 'Mailspike BL', host: 'bl.mailspike.net' },
  { name: 'SpamRATS Dyna', host: 'dyna.spamrats.com' },
  { name: 'Backscatterer', host: 'ips.backscatterer.org' },
  { name: 'UCEPROTECT-1', host: 'dnsbl-1.uceprotect.net' }
];

export async function checkBlacklist(targetInput: string) {
  let target = targetInput.trim().toLowerCase();
  let ipToCheck = target;

  const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
  if (!isIp) {
    const domain = sanitizeDomain(target);
    try {
      const resolved = await dns.resolve4(domain);
      if (resolved.length > 0) {
        ipToCheck = resolved[0];
      } else {
        throw new Error(`Could not resolve A record for domain "${domain}"`);
      }
    } catch (err: any) {
      return {
        target,
        error: `DNS resolution failed: ${err.message}`
      };
    }
  }

  const reversedIp = ipToCheck.split('.').reverse().join('.');

  const checks = await Promise.all(
    DNSBL_PROVIDERS.map(async (provider) => {
      const queryHost = `${reversedIp}.${provider.host}`;
      try {
        const res = await dns.resolve4(queryHost);
        return {
          provider: provider.name,
          host: provider.host,
          listed: true,
          returnCodes: res
        };
      } catch (err: any) {
        const code = err?.code || '';
        const cleanNotListed = code === 'ENOTFOUND' || code === 'ENODATA';
        return {
          provider: provider.name,
          host: provider.host,
          listed: false,
          status: cleanNotListed ? 'CLEAN' : 'UNAVAILABLE',
          returnCodes: [],
          ...(cleanNotListed ? {} : { note: code || err?.message || 'Lookup failed' })
        };
      }
    })
  );

  const listedCount = checks.filter((c) => c.listed).length;

  return {
    target,
    ip: ipToCheck,
    status: listedCount === 0 ? 'CLEAN' : 'LISTED',
    listedCount,
    totalChecked: DNSBL_PROVIDERS.length,
    results: checks
  };
}
