import dns from 'node:dns/promises';
import { sanitizeIp } from '../utils/security.js';

export async function lookupIp(ipInput: string) {
  const ip = sanitizeIp(ipInput);

  let geo: any = {};
  try {
    const res = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query`, {
      signal: AbortSignal.timeout(6000)
    });
    if (res.ok) {
      const data: any = await res.json();
      if (data.status === 'success') {
        geo = data;
      }
    }
  } catch {}

  // Reverse DNS PTR lookup
  let reversePtr: string[] = [];
  try {
    reversePtr = await dns.reverse(ip);
  } catch {}

  return {
    ip,
    country: geo.country || 'Unknown',
    countryCode: geo.countryCode || 'Unknown',
    region: geo.regionName || 'Unknown',
    city: geo.city || 'Unknown',
    postalCode: geo.zip || 'Unknown',
    timezone: geo.timezone || 'Unknown',
    latitude: geo.lat || null,
    longitude: geo.lon || null,
    isp: geo.isp || 'Unknown',
    organization: geo.org || 'Unknown',
    asn: geo.as || 'Unknown',
    reverseDns: reversePtr.length > 0 ? reversePtr : ['No PTR record found']
  };
}
