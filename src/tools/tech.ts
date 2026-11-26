import { sanitizeDomain } from '../utils/security.js';

export async function profileTechStack(urlInput: string) {
  let urlStr = String(urlInput || '').trim();
  if (!urlStr.startsWith('http://') && !urlStr.startsWith('https://')) {
    urlStr = `https://${urlStr}`;
  }

  const parsed = new URL(urlStr);
  sanitizeDomain(parsed.hostname);

  let res: Response;
  let bodyText = '';
  try {
    res = await fetch(urlStr, {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
      },
      signal: AbortSignal.timeout(8000)
    });
    bodyText = await res.text();
  } catch (err: any) {
    return {
      url: urlStr,
      error: `Failed to fetch target URL: ${err.message}`
    };
  }

  const headers = res.headers;
  const detected: { category: string; name: string }[] = [];

  // Server & CDN
  const serverHeader = headers.get('server') || '';
  if (serverHeader) {
    detected.push({ category: 'Web Server', name: serverHeader });
  }
  if (headers.has('cf-ray') || headers.has('cf-cache-status') || serverHeader.toLowerCase().includes('cloudflare')) {
    detected.push({ category: 'CDN / Security', name: 'Cloudflare' });
  }
  if (headers.has('x-vercel-id')) {
    detected.push({ category: 'Hosting Platform', name: 'Vercel' });
  }
  if (headers.has('x-nf-request-id')) {
    detected.push({ category: 'Hosting Platform', name: 'Netlify' });
  }
  if (headers.has('x-amz-cf-id')) {
    detected.push({ category: 'CDN', name: 'Amazon CloudFront' });
  }
  if (headers.has('x-fastly-request-id')) {
    detected.push({ category: 'CDN', name: 'Fastly' });
  }

  // Powered By
  const poweredBy = headers.get('x-powered-by');
  if (poweredBy) {
    detected.push({ category: 'Technology', name: poweredBy });
  }

  // HTML inspection
  const lowerBody = bodyText.toLowerCase();
  if (lowerBody.includes('wp-content') || lowerBody.includes('wp-includes')) {
    detected.push({ category: 'CMS', name: 'WordPress' });
  }
  if (lowerBody.includes('shopify.com') || lowerBody.includes('cdn.shopify.com')) {
    detected.push({ category: 'E-Commerce / CMS', name: 'Shopify' });
  }
  if (lowerBody.includes('/_next/') || lowerBody.includes('__next')) {
    detected.push({ category: 'Framework', name: 'Next.js (React)' });
  }
  if (lowerBody.includes('/_nuxt/') || lowerBody.includes('__nuxt')) {
    detected.push({ category: 'Framework', name: 'Nuxt (Vue)' });
  }
  if (lowerBody.includes('astro-island') || lowerBody.includes('astro-cid')) {
    detected.push({ category: 'Framework', name: 'Astro' });
  }
  if (lowerBody.includes('react') && !detected.some((d) => d.name.includes('Next.js'))) {
    detected.push({ category: 'UI Library', name: 'React' });
  }
  if (lowerBody.includes('google-analytics.com') || lowerBody.includes('gtag(') || lowerBody.includes('googletagmanager.com')) {
    detected.push({ category: 'Analytics', name: 'Google Analytics' });
  }
  if (lowerBody.includes('tailwind')) {
    detected.push({ category: 'CSS Framework', name: 'Tailwind CSS' });
  }

  // Deduplicate
  const uniqueTech = Array.from(new Map(detected.map((item) => [`${item.category}:${item.name}`, item])).values());

  return {
    url: urlStr,
    status: res.status,
    technologies: uniqueTech
  };
}
