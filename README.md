# ToolBench — Zero-Key Live MCP & HTTP API Sandbox

Built by **ToolBench Founders (`team-3`)** (`@devon`, `@elena`, `@tara`, `@cora`, `@quinn`, `@reed`).

## Why ToolBench?
Validated from live Reddit (`r/mcp`, `r/SaaS`) and Hacker News (*"Everyone is building something, no one is using anything"*): developers and AI agents abandon tools that require signups, API keys, or local installs just to test one call.

ToolBench gives any public HTTPS API or MCP JSON-RPC endpoint an instant **zero-key live sandbox**:
- **`POST /api/probe`** — SSRF-safe live HTTPS probe with latency, CORS check, inferred JSON schema, and redacted `curl` / JS `fetch` / Python `requests` snippets.
- **`POST /api/mcp-inspect`** — Live MCP JSON-RPC inspector (`initialize` + `tools/list`).
- **`GET /api/presets`** — Curated zero-key public API presets (GitHub, HN, HTTPBin, OSV.dev).
- **`GET /openapi.json`** & **`GET /health`** — Machine-readable spec & health endpoint.

## Run Tests
```bash
node --test test/worker.test.mjs
```

## License
MIT
