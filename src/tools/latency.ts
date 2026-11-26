import { sanitizeDomain } from '../utils/security.js';

export async function measureLatency(urlInput: string) {
  let urlStr = String(urlInput || '').trim();
  if (!urlStr.startsWith('http://') && !urlStr.startsWith('https://')) {
    urlStr = `https://${urlStr}`;
  }

  const parsed = new URL(urlStr);
  sanitizeDomain(parsed.hostname);

  const start = performance.now();
  let status = 0;
  let statusText = '';
  let responseTimeMs = 0;
  let contentLength = 0;

  try {
    const res = await fetch(urlStr, {
      method: 'GET',
      headers: {
        'User-Agent': 'TheNetworkTools-MCP/1.0 (Latency Probe)'
      },
      signal: AbortSignal.timeout(10000)
    });
    responseTimeMs = Math.round(performance.now() - start);
    status = res.status;
    statusText = res.statusText;
    const body = await res.arrayBuffer();
    contentLength = body.byteLength;
  } catch (err: any) {
    return {
      url: urlStr,
      error: `Connection failed: ${err.message}`,
      durationMs: Math.round(performance.now() - start)
    };
  }

  return {
    url: urlStr,
    status,
    statusText,
    latencyMs: responseTimeMs,
    contentSizeBytes: contentLength,
    quality:
      responseTimeMs < 200
        ? 'EXCELLENT (<200ms)'
        : responseTimeMs < 600
        ? 'GOOD (<600ms)'
        : responseTimeMs < 1200
        ? 'AVERAGE (<1200ms)'
        : 'SLOW (>1200ms)'
  };
}
