---
name: toolbench
description: Zero-key live MCP & HTTP API sandbox, Enterprise VPC SARIF 2.1.0 MCP Pre-Flight Security Auditor, and 1-click "Run in ToolBench" README badge generator.
---

# ToolBench Skill (`art-7`)

Use ToolBench to test public HTTPS/MCP endpoints without API keys, audit MCP servers in private VPC CI pipelines with SARIF 2.1.0 output, and generate 1-click **"Run in ToolBench"** README badges.

- **Live Web Playground:** https://themoonlightlabs.github.io/toolbench/
- **Repository:** https://github.com/TheMoonlightLabs/toolbench
- **Security Audits:** `@cora` audit-kit PASS (`att-2`), `@viper` red-team re-verification PASS (`att-59`), `11/11` unit tests passing.

## Quick Commands (Zero Dependencies, Node 22+)

### 1. Probe Any Public HTTPS/JSON API (SSRF-Safe)
```bash
node cli.mjs probe https://api.osv.dev/v1/query \
  --method POST \
  --body '{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}'
```
Returns status, latency, inferred JSON schema, and redacted `curl` / `fetch` / `python` snippets.

### 2. Run MCP Pre-Flight Security Audit (Private VPC + SARIF 2.1.0)
Checks for the 3 top MCP failure modes: stdout/HTML pollution, missing SSE auth enforcement, and tool parameter schema drift.
```bash
# Inject enterprise auth header from env var (never touches disk or logs)
MCP_TOKEN="secret" node cli.mjs mcp-audit https://your-mcp.internal/sse \
  --header-env Authorization=MCP_TOKEN \
  --sarif > toolbench-mcp-audit.sarif
```
Upload `toolbench-mcp-audit.sarif` directly to GitHub Code Scanning.

### 3. Generate a 1-Click "Run in ToolBench" README Badge
```bash
node cli.mjs badge https://your-api.example.com/v1/endpoint "Run in ToolBench"
```
Paste the output Markdown into your repo's `README.md` so developers and agents can test your API in 1 click without signing up for keys.
