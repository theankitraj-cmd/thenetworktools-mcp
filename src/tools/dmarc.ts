import { sanitizeDomain } from '../utils/security.js';

async function fetchTxt(name: string): Promise<string[]> {
  try {
    const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(6000)
    });
    if (!res.ok) return [];
    const data: any = await res.json();
    if (!data.Answer) return [];
    return data.Answer.map((a: any) => String(a.data).replace(/^"|"$/g, '').replace(/"\s*"/g, ''));
  } catch {
    return [];
  }
}

export async function analyzeDmarc(domainInput: string) {
  const domain = sanitizeDomain(domainInput);

  // 1. DMARC record lookup (_dmarc.domain)
  const dmarcRecords = await fetchTxt(`_dmarc.${domain}`);
  const dmarcRaw = dmarcRecords.find((r) => r.startsWith('v=DMARC1'));

  const dmarcParsed: Record<string, string> = {};
  if (dmarcRaw) {
    const tags = dmarcRaw.split(';');
    for (const tag of tags) {
      const [k, v] = tag.split('=').map((s) => s.trim());
      if (k && v) dmarcParsed[k.toLowerCase()] = v;
    }
  }

  // 2. SPF record lookup (domain)
  const rootRecords = await fetchTxt(domain);
  const spfRaw = rootRecords.find((r) => r.startsWith('v=spf1'));

  const spfAnalysis = {
    record: spfRaw || null,
    hasSpf: Boolean(spfRaw),
    allMechanism: spfRaw ? spfRaw.match(/[+\-~?]all/)?.[0] || 'missing' : null,
    includeCount: spfRaw ? (spfRaw.match(/include:/g) || []).length : 0
  };

  // Evaluate enforcement status
  let enforcementLevel = 'NONE';
  if (dmarcParsed.p === 'reject') enforcementLevel = 'STRICT (Reject)';
  else if (dmarcParsed.p === 'quarantine') enforcementLevel = 'MODERATE (Quarantine)';
  else if (dmarcParsed.p === 'none') enforcementLevel = 'MONITORING ONLY (No protection against spoofing)';

  return {
    domain,
    dmarc: {
      hasDmarc: Boolean(dmarcRaw),
      raw: dmarcRaw || null,
      policy: dmarcParsed.p || 'none',
      subdomainPolicy: dmarcParsed.sp || dmarcParsed.p || 'none',
      percentage: dmarcParsed.pct ? parseInt(dmarcParsed.pct, 10) : 100,
      reportingEmailRua: dmarcParsed.rua || null,
      forensicEmailRuf: dmarcParsed.ruf || null,
      enforcementStatus: enforcementLevel
    },
    spf: spfAnalysis,
    recommendations: [
      !dmarcRaw
        ? 'CRITICAL: No DMARC record found. Publish a TXT record at _dmarc.' + domain + ' to protect against email spoofing.'
        : dmarcParsed.p === 'none'
        ? 'WARNING: DMARC policy is "none". Spoofed emails are not blocked by receiving mail servers. Upgrade to "quarantine" or "reject".'
        : 'GOOD: DMARC policy is actively enforced.',
      !spfRaw
        ? 'CRITICAL: No SPF record found. Legitimate emails may land in recipient spam folders.'
        : spfAnalysis.allMechanism === '+all'
        ? 'DANGER: SPF ends with "+all", allowing any server in the world to send mail on your behalf. Change to "-all" or "~all".'
        : 'GOOD: SPF record is present with valid mechanism.'
    ]
  };
}
