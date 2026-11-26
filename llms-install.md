# Automated MCP Server Installation Guide (`the-network-tools`)

This guide allows AI coding agents (Cline, Roo Code, Cursor, Claude Code) to install and configure **The Network Tools MCP Server** without human guesswork.

## Option 1: Remote Streamable HTTP (Fastest, Zero Build Steps)

If the client supports remote Streamable HTTP MCP servers (`url` transport), no local build or installation is needed.

Add the following entry to your MCP settings file (e.g., `cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "the-network-tools": {
      "url": "https://thenetworktools.com/mcp"
    }
  }
}
```

- Endpoint URL: `https://thenetworktools.com/mcp`
- Authentication: None required (read-only public diagnostics).

## Option 2: Local Stdio via npx (Zero Clone)

```json
{
  "mcpServers": {
    "the-network-tools": {
      "command": "npx",
      "args": ["-y", "thenetworktools-mcp"]
    }
  }
}
```

## Option 3: Local Stdio Build (Full 12-Tool Suite)

If the client uses local `stdio` transport (recommended when probing local network ports or all 12 tools):

### Step 1: Prerequisites
Ensure Node.js `>= 20` and `npm` are installed:

```bash
node -v
```

### Step 2: Clone and Build

Pick a permanent directory (for example `~/mcp-servers/thenetworktools-mcp`):

```bash
mkdir -p ~/mcp-servers
git clone https://github.com/theankitraj-cmd/thenetworktools-mcp.git ~/mcp-servers/thenetworktools-mcp
cd ~/mcp-servers/thenetworktools-mcp
npm install
npm run build
```

### Step 3: Verify the Build

```bash
node ~/mcp-servers/thenetworktools-mcp/dist/index.js --help
```

### Step 4: Configure MCP Client (`cline_mcp_settings.json`)

Expand `$HOME` to the actual absolute path on disk:

```json
{
  "mcpServers": {
    "the-network-tools": {
      "command": "node",
      "args": ["/ABSOLUTE/PATH/TO/mcp-servers/thenetworktools-mcp/dist/index.js"],
      "disabled": false,
      "autoApprove": [
        "dns_lookup",
        "ip_intelligence",
        "whois_lookup",
        "ssl_certificate",
        "security_headers",
        "dmarc_analyze",
        "blacklist_check",
        "subdomain_scanner",
        "port_scanner",
        "tech_stack_profiler",
        "subnet_calculator",
        "http_latency"
      ]
    }
  }
}
```
