import { sanitizeDomain } from '../utils/security.js';

interface HeaderCheck {
  header: string;
  present: boolean;
  value: string | null;
  score: number;
  recommendation: string;
}

export async function auditSecurityHeaders(targetUrl: string) {
  let urlStr = String(targetUrl || '').trim();
  if (!urlStr.startsWith('http://') && !urlStr.startsWith('https://')) {
    urlStr = `https://${urlStr}`;
  }

  const parsed = new URL(urlStr);
  sanitizeDomain(parsed.hostname); // SSRF protection

  let res: Response;
  try {
    res = await fetch(urlStr, {
      method: 'GET',
      redirect: 'follow',
      headers: {
        'User-Agent': 'TheNetworkTools-MCP/1.0 (Security Header Scanner)'
      },
      signal: AbortSignal.timeout(8000)
    });
  } catch (err: any) {
    return {
      url: urlStr,
      error: `Failed to fetch target URL: ${err.message}`
    };
  }

  const headers = res.headers;

  const checks: HeaderCheck[] = [
    {
      header: 'Strict-Transport-Security',
      present: headers.has('strict-transport-security'),
      value: headers.get('strict-transport-security'),
      score: headers.has('strict-transport-security') ? 25 : 0,
      recommendation: 'Enforces HTTPS encryption. Set max-age=31536000; includeSubDomains; preload.'
    },
    {
      header: 'Content-Security-Policy',
      present: headers.has('content-security-policy'),
      value: headers.get('content-security-policy'),
      score: headers.has('content-security-policy') ? 30 : 0,
      recommendation: 'Prevents XSS, code injection, and data exfiltration. Define allowed script/style sources.'
    },
    {
      header: 'X-Frame-Options',
      present: headers.has('x-frame-options'),
      value: headers.get('x-frame-options'),
      score: headers.has('x-frame-options') ? 15 : 0,
      recommendation: 'Prevents clickjacking attacks. Set DENY or SAMEORIGIN.'
    },
    {
      header: 'X-Content-Type-Options',
      present: headers.has('x-content-type-options'),
      value: headers.get('x-content-type-options'),
      score: headers.get('x-content-type-options')?.toLowerCase().includes('nosniff') ? 10 : 0,
      recommendation: 'Prevents MIME-type sniffing. Set to "nosniff".'
    },
    {
      header: 'Referrer-Policy',
      present: headers.has('referrer-policy'),
      value: headers.get('referrer-policy'),
      score: headers.has('referrer-policy') ? 10 : 0,
      recommendation: 'Protects user privacy across origins. Set strict-origin-when-cross-origin.'
    },
    {
      header: 'Permissions-Policy',
      present: headers.has('permissions-policy'),
      value: headers.get('permissions-policy'),
      score: headers.has('permissions-policy') ? 10 : 0,
      recommendation: 'Restricts browser device APIs (camera, microphone, geolocation).'
    }
  ];

  const totalScore = checks.reduce((acc, c) => acc + c.score, 0);
  let grade = 'F';
  if (totalScore >= 90) grade = 'A+';
  else if (totalScore >= 80) grade = 'A';
  else if (totalScore >= 65) grade = 'B';
  else if (totalScore >= 50) grade = 'C';
  else if (totalScore >= 35) grade = 'D';

  return {
    url: urlStr,
    status: res.status,
    grade,
    score: totalScore,
    maxScore: 100,
    server: headers.get('server') || 'Hidden',
    checks: checks.map((c) => ({
      header: c.header,
      status: c.present ? 'PASS' : 'MISSING',
      value: c.value,
      recommendation: c.present ? 'Configured properly.' : c.recommendation
    }))
  };
}
