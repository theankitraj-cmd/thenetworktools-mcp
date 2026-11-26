import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

import { lookupDns } from './tools/dns.js';
import { lookupIp } from './tools/ip.js';
import { lookupWhois } from './tools/whois.js';
import { inspectSsl } from './tools/ssl.js';
import { auditSecurityHeaders } from './tools/headers.js';
import { analyzeDmarc } from './tools/dmarc.js';
import { checkBlacklist } from './tools/blacklist.js';
import { scanSubdomains } from './tools/subdomains.js';
import { scanPorts } from './tools/ports.js';
import { profileTechStack } from './tools/tech.js';
import { calculateSubnet } from './tools/subnet.js';
import { measureLatency } from './tools/latency.js';

// CLI flags check
const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  console.log('1.0.0');
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  console.log(`
The Network Tools MCP Server
Official Model Context Protocol server for thenetworktools.com

Usage:
  npx @thenetworktools/mcp
  node dist/index.js

Available Tools:
  - dns_lookup: Query authoritative DNS records (A, AAAA, MX, TXT, CNAME, NS, SOA) via DoH
  - ip_intelligence: Inspect IP routing, ASN, ISP, country, city, and reverse DNS PTR
  - whois_lookup: ICANN RDAP registration date, expiry date, registrar, status codes
  - ssl_certificate: Real-time TLS certificate validity, expiration, issuer, and SANs
  - security_headers: Audit HSTS, CSP, X-Frame-Options, Permissions-Policy headers
  - dmarc_analyze: DMARC policy enforcement, SPF records, and email deliverability posture
  - blacklist_check: Check IP or domain reputation against major DNSBL blacklists
  - subdomain_scanner: Enumerate subdomains via certificate transparency logs
  - port_scanner: Check common web and network TCP ports (80, 443, 22, 3306, etc.)
  - tech_stack_profiler: Detect web server, CDN, CMS, and frontend frameworks
  - subnet_calculator: Compute IPv4 CIDR network, netmask, usable IPs, broadcast
  - http_latency: Measure HTTP TTFB and round-trip response latency
`);
  process.exit(0);
}

// Initialize MCP Server
const server = new McpServer({
  name: 'the-network-tools',
  version: '1.0.0'
});

const formatResult = (data: any) => ({
  content: [
    {
      type: 'text' as const,
      text: typeof data === 'string' ? data : JSON.stringify(data, null, 2)
    }
  ]
});

// Tool 1: DNS Lookup
server.tool(
  'dns_lookup',
  'Query authoritative DNS records (A, AAAA, MX, TXT, CNAME, NS, SOA) for any domain using RFC-compliant DNS over HTTPS.',
  {
    domain: z.string().describe('Target domain name (e.g. "github.com")'),
    recordType: z
      .enum(['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'ALL'])
      .optional()
      .default('ALL')
      .describe('DNS record type to look up. Default is ALL.')
  },
  async ({ domain, recordType }) => {
    try {
      const res = await lookupDns(domain, recordType);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 2: IP Intelligence
server.tool(
  'ip_intelligence',
  'Look up IP routing telemetry, country, city, Autonomous System Number (ASN), ISP, and reverse DNS PTR hostname mapping.',
  {
    ip: z.string().describe('Public IPv4 or IPv6 address (e.g. "1.1.1.1" or "8.8.8.8")')
  },
  async ({ ip }) => {
    try {
      const res = await lookupIp(ip);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 3: WHOIS / RDAP Lookup
server.tool(
  'whois_lookup',
  'Perform authoritative ICANN RDAP / WHOIS lookup for registration date, expiry date, registrar name, nameservers, and status flags.',
  {
    domain: z.string().describe('Target domain name (e.g. "stripe.com")')
  },
  async ({ domain }) => {
    try {
      const res = await lookupWhois(domain);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 4: SSL Certificate Inspector
server.tool(
  'ssl_certificate',
  'Inspect TLS/SSL certificate validity, days until expiry, issuer authority, protocol version, and Subject Alternative Names (SANs).',
  {
    domain: z.string().describe('HTTPS domain name to check (e.g. "cloudflare.com")'),
    port: z.number().optional().default(443).describe('TLS port (default: 443)')
  },
  async ({ domain, port }) => {
    try {
      const res = await inspectSsl(domain, port);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 5: Security Headers Audit
server.tool(
  'security_headers',
  'Audit HTTP security headers including HSTS, Content-Security-Policy (CSP), X-Frame-Options, and Permissions-Policy with remediation scores.',
  {
    url: z.string().describe('Target URL or domain (e.g. "https://example.com")')
  },
  async ({ url }) => {
    try {
      const res = await auditSecurityHeaders(url);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 6: DMARC & Email Deliverability Analyzer
server.tool(
  'dmarc_analyze',
  'Inspect domain email authentication posture: DMARC policy enforcement (none/quarantine/reject), SPF record configuration, and anti-spoofing coverage.',
  {
    domain: z.string().describe('Target domain (e.g. "google.com")')
  },
  async ({ domain }) => {
    try {
      const res = await analyzeDmarc(domain);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 7: Blacklist & Reputation Checker
server.tool(
  'blacklist_check',
  'Check if an IP address or domain is blacklisted on major DNSBL anti-spam reputation lists (Spamhaus, Barracuda, SpamCop, SORBS).',
  {
    target: z.string().describe('IP address or domain to check')
  },
  async ({ target }) => {
    try {
      const res = await checkBlacklist(target);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 8: Subdomain Scanner
server.tool(
  'subdomain_scanner',
  'Discover active subdomains for a domain name via Certificate Transparency logs and public DNS intelligence.',
  {
    domain: z.string().describe('Root domain name (e.g. "github.com")')
  },
  async ({ domain }) => {
    try {
      const res = await scanSubdomains(domain);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 9: Port Scanner
server.tool(
  'port_scanner',
  'Check TCP port accessibility for common network services (HTTP, HTTPS, SSH, SMTP, MySQL, etc.).',
  {
    host: z.string().describe('Target host or domain'),
    ports: z.array(z.number()).optional().describe('List of TCP ports to probe (default: common 10 ports)')
  },
  async ({ host, ports }) => {
    try {
      const res = await scanPorts(host, ports);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 10: Tech Stack Profiler
server.tool(
  'tech_stack_profiler',
  'Identify web server, CDN provider, CMS, UI frameworks, and analytics technologies running on a website.',
  {
    url: z.string().describe('Website URL (e.g. "https://vercel.com")')
  },
  async ({ url }) => {
    try {
      const res = await profileTechStack(url);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 11: Subnet Calculator
server.tool(
  'subnet_calculator',
  'Calculate IPv4 CIDR subnet properties: network address, netmask, wildcard mask, usable host range, broadcast address, and host count.',
  {
    cidr: z.string().describe('IPv4 CIDR notation (e.g. "192.168.1.0/24" or "10.0.0.0/16")')
  },
  async ({ cidr }) => {
    try {
      const res = calculateSubnet(cidr);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Tool 12: HTTP Latency & TTFB
server.tool(
  'http_latency',
  'Measure HTTP response time, Time To First Byte (TTFB), status code, and payload size for a target URL.',
  {
    url: z.string().describe('Target URL (e.g. "https://google.com")')
  },
  async ({ url }) => {
    try {
      const res = await measureLatency(url);
      return formatResult(res);
    } catch (err: any) {
      return formatResult({ error: err.message });
    }
  }
);

// Resource 1: DNS Best Practices
server.resource(
  'dns-guide',
  'network-tools://docs/dns',
  async (uri) => ({
    contents: [
      {
        uri: uri.href,
        mimeType: 'text/markdown',
        text: `# DNS Record Types Cheat Sheet
- **A**: Maps hostname to IPv4 address (e.g. 192.0.2.1)
- **AAAA**: Maps hostname to IPv6 address (e.g. 2001:db8::1)
- **CNAME**: Alias pointing to another canonical hostname
- **MX**: Mail exchange server and priority
- **TXT**: Arbitrary text; used for SPF (v=spf1), DMARC (v=DMARC1), DKIM, site verification
- **NS**: Authoritative nameservers delegating the zone
- **SOA**: Start of Authority; zone administrator and TTL timers
- **PTR**: Reverse DNS mapping IP address to canonical hostname
`
      }
    ]
  })
);

// Resource 2: Security Headers Best Practice Guide
server.resource(
  'security-headers-guide',
  'network-tools://docs/security-headers',
  async (uri) => ({
    contents: [
      {
        uri: uri.href,
        mimeType: 'text/markdown',
        text: `# Production Security Headers Standard
- **Strict-Transport-Security**: max-age=31536000; includeSubDomains; preload
- **Content-Security-Policy**: default-src 'self'; script-src 'self'; object-src 'none'
- **X-Frame-Options**: DENY
- **X-Content-Type-Options**: nosniff
- **Referrer-Policy**: strict-origin-when-cross-origin
- **Permissions-Policy**: camera=(), microphone=(), geolocation=()
`
      }
    ]
  })
);

// Prompt 1: Comprehensive Domain Audit
server.prompt(
  'audit_domain',
  'Perform a comprehensive infrastructure and security audit of a domain name',
  { domain: z.string().describe('Domain name to audit (e.g. "example.com")') },
  ({ domain }) => ({
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `Please perform a thorough audit of the domain "${domain}".
1. Query its DNS records (A, AAAA, MX, TXT, NS) with dns_lookup.
2. Inspect its SSL/TLS certificate validity and expiration using ssl_certificate.
3. Check its HTTP security headers with security_headers.
4. Verify email authentication (SPF & DMARC) with dmarc_analyze.
5. Check if its IP is flagged on any DNSBL anti-spam lists with blacklist_check.
Summarize the findings and highlight any vulnerabilities or misconfigurations with clear action items.`
        }
      }
    ]
  })
);

// Prompt 2: Email Deliverability Troubleshooting
server.prompt(
  'diagnose_email_deliverability',
  'Diagnose why emails sent from a domain might be bouncing, marked as spam, or failing authentication',
  { domain: z.string().describe('Email sender domain (e.g. "company.com")') },
  ({ domain }) => ({
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `Please diagnose email deliverability for domain "${domain}".
1. Analyze DMARC and SPF records using dmarc_analyze.
2. Verify MX mail exchange records with dns_lookup.
3. Check domain and MX IP reputation with blacklist_check.
Provide a clear analysis of why emails might land in spam folders and step-by-step instructions to fix any issues.`
        }
      }
    ]
  })
);

// Connect Stdio Transport
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('The Network Tools MCP Server running on stdio');
}

main().catch((error) => {
  console.error('Fatal error in MCP server:', error);
  process.exit(1);
});
