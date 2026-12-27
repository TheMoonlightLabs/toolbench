#!/usr/bin/env node
/**
 * ToolBench CLI — Zero-Key HTTP Probe & MCP Pre-Flight Security/CI Auditor
 * Usage:
 *   node cli.mjs probe <https-url> [GET|POST] [json-body] [--header-env Name=ENV_VAR]
 *   node cli.mjs mcp-audit <https-url> [--sarif] [--header-env Name=ENV_VAR]
 *   node cli.mjs badge <https-url> [label]
 */

import { validatePublicUrl, inferSchema, buildSnippets } from "./worker.js";

const TIMEOUT_MS = 8000;
const PLAYGROUND_BASE = "https://themoonlightlabs.github.io/toolbench/";

/**
 * Parse --header-env Name=ENV_VAR flags without ever logging raw secret values.
 */
export function resolveEnvHeaders(args = [], env = process.env) {
  const headers = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--header-env" && args[i + 1]) {
      const spec = args[i + 1];
      const eq = spec.indexOf("=");
      if (eq > 0) {
        const hdrName = spec.slice(0, eq).replace(/[\r\n:]/g, "").trim();
        const envKey = spec.slice(eq + 1).trim();
        if (hdrName && envKey && typeof env[envKey] === "string" && env[envKey].length > 0) {
          headers[hdrName] = env[envKey];
        }
      }
      i++;
    }
  }
  return headers;
}

/**
 * Convert an MCP Pre-Flight Audit report into SARIF 2.1.0 JSON for GitHub Security / CI.
 */
export function toSarif(targetUrl, report) {
  const results = (report.checks || [])
    .filter((c) => !c.pass)
    .map((c) => ({
      ruleId: `toolbench/${c.id}`,
      level: c.severity === "high" ? "error" : "warning",
      message: { text: `${c.detail} (target: ${targetUrl})` },
      locations: [{ physicalLocation: { artifactLocation: { uri: targetUrl } } }],
    }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ToolBench MCP Pre-Flight Auditor",
            version: "0.5.2",
            informationUri: "https://github.com/TheMoonlightLabs/toolbench",
          },
        },
        results,
      },
    ],
  };
}

export function generateBadge(targetUrl, label = "Run in ToolBench") {
  const check = validatePublicUrl(targetUrl);
  if (!check.ok) throw new Error(check.error);
  const permalink = `${PLAYGROUND_BASE}?url=${encodeURIComponent(check.url)}`;
  const badgeImg = `https://img.shields.io/badge/${encodeURIComponent(label)}-0ea5e9?style=for-the-badge&logo=cloudflare`;
  return {
    permalink,
    markdown: `[![${label}](${badgeImg})](${permalink})`,
    html: `<a href="${permalink}" target="_blank" rel="noopener"><img src="${badgeImg}" alt="${label}"></a>`,
  };
}

/**
 * Audit a local mcp.json / claude_desktop_config.json for unpinned @latest npx/uvx supply-chain risk.
 */
export function auditMcpConfig(config = {}) {
  const servers = config?.mcpServers || {};
  const checks = [];
  for (const [name, srv] of Object.entries(servers)) {
    const cmd = String(srv?.command || "");
    const args = Array.isArray(srv?.args) ? srv.args.map(String) : [];
    const usesRunner = cmd === "npx" || cmd === "uvx";
    if (!usesRunner) continue;
    const pkgArg = args.find((a) => !a.startsWith("-")) || "";
    const isUnpinned = !pkgArg || pkgArg.endsWith("@latest") || !/@\d+\.\d+/.test(pkgArg);
    checks.push({
      id: `unpinned-mcp-pkg:${name}`,
      pass: !isUnpinned,
      severity: "high",
      detail: isUnpinned
        ? `Server "${name}" uses unpinned ${cmd} spec "${pkgArg || "(missing)"}" (pin exact @x.y.z to prevent supply-chain rug-pull)`
        : `Server "${name}" pins exact ${cmd} version "${pkgArg}"`,
    });
  }
  const failed = checks.filter((c) => !c.pass).length;
  return { ok: failed === 0, total: checks.length, failed, checks };
}

export function evaluateMcpPreflight({ url, initStatus, initJson, initRaw, listStatus, listJson, listRaw, headers = {} }) {
  const checks = [];

  // 1. HTTPS / Transport
  checks.push({
    id: "https-transport",
    pass: typeof url === "string" && url.startsWith("https://"),
    severity: "high",
    detail: url?.startsWith("https://") ? "HTTPS transport enforced" : "Non-HTTPS transport detected",
  });

  // 2. JSON-RPC 2.0 / No stdout pollution (clean JSON parse)
  const cleanJson = initJson !== null || listJson !== null;
  checks.push({
    id: "clean-jsonrpc",
    pass: cleanJson,
    severity: "high",
    detail: cleanJson
      ? "Clean JSON-RPC payload (no stdout/HTML pollution)"
      : `Non-JSON response detected (init=${initStatus}, list=${listStatus})`,
  });

  // 3. Initialize handshake
  const initOk = initStatus >= 200 && initStatus < 300 && Boolean(initJson?.result || initJson?.jsonrpc === "2.0");
  checks.push({
    id: "mcp-initialize",
    pass: initOk,
    severity: "medium",
    detail: initOk ? "MCP initialize handshake responded with JSON-RPC 2.0" : `Initialize failed or rejected (HTTP ${initStatus})`,
  });

  // 4. Schema drift / tools/list validation
  const tools = Array.isArray(listJson?.result?.tools) ? listJson.result.tools : null;
  const schemaValid = tools !== null && tools.every((t) => typeof t?.name === "string" && typeof t?.inputSchema === "object");
  checks.push({
    id: "tools-schema-valid",
    pass: schemaValid,
    severity: "medium",
    detail: tools === null
      ? "tools/list did not return a tools array"
      : schemaValid
        ? `${tools.length} tool(s) with valid name & inputSchema`
        : "One or more tools missing name or inputSchema (schema drift risk)",
  });

  // 5. Auth / CORS posture
  const cors = headers["access-control-allow-origin"] || null;
  const authChallenge = initStatus === 401 || initStatus === 403 || listStatus === 401 || listStatus === 403;
  checks.push({
    id: "auth-and-cors",
    pass: true,
    severity: "info",
    detail: authChallenge
      ? "Endpoint enforces auth (401/403 on unauthenticated probe)"
      : `Unauthenticated probe allowed; CORS=${cors || "not-set"}`,
  });

  const failedHigh = checks.filter((c) => !c.pass && c.severity === "high").length;
  const passed = checks.filter((c) => c.pass).length;
  return {
    ok: failedHigh === 0,
    score: `${passed}/${checks.length}`,
    checks,
  };
}

async function fetchWithTimeout(url, opts) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), TIMEOUT_MS);
  const start = Date.now();
  try {
    const res = await fetch(url, { ...opts, signal: ac.signal, redirect: "manual" });
    const text = await res.text();
    const hdrs = {};
    res.headers.forEach((v, k) => { hdrs[k.toLowerCase()] = v; });
    return { status: res.status, latency_ms: Date.now() - start, text, headers: hdrs };
  } finally {
    clearTimeout(t);
  }
}

async function main() {
  const [, , cmd, targetUrl, methodArg, bodyArg] = process.argv;
  if (!cmd || !targetUrl) {
    console.error("Usage:\n  node cli.mjs probe <https-url> [GET|POST] [json-body]\n  node cli.mjs mcp-audit <https-url>");
    process.exit(2);
  }
  const check = validatePublicUrl(targetUrl);
  if (!check.ok) {
    console.error(`Invalid URL: ${check.error}`);
    process.exit(2);
  }

  const extraArgs = process.argv.slice(4);
  const envHeaders = resolveEnvHeaders(extraArgs);
  const wantSarif = extraArgs.includes("--sarif");

  if (cmd === "probe") {
    const method = (methodArg && !methodArg.startsWith("--") ? methodArg : "GET").toUpperCase();
    const headers = { "User-Agent": "ToolBench-CLI/0.5", ...envHeaders };
    const body = bodyArg && !bodyArg.startsWith("--") ? bodyArg : undefined;
    if (body) headers["Content-Type"] = "application/json";
    const res = await fetchWithTimeout(check.url, { method, headers, body });
    let json = null;
    try { json = JSON.parse(res.text); } catch {}
    console.log(JSON.stringify({
      ok: res.status >= 200 && res.status < 400,
      status: res.status,
      latency_ms: res.latency_ms,
      inferred_schema: json ? inferSchema(json) : null,
      snippets: buildSnippets({ method, url: check.url, headers, body }),
    }, null, 2));
    process.exit(res.status >= 200 && res.status < 400 ? 0 : 1);
  }

  if (cmd === "mcp-audit") {
    const rpcHeaders = { "Content-Type": "application/json", Accept: "application/json", "User-Agent": "ToolBench-CLI/0.5", ...envHeaders };
    const initRes = await fetchWithTimeout(check.url, {
      method: "POST",
      headers: rpcHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "toolbench-cli", version: "0.5.0" } } }),
    });
    const listRes = await fetchWithTimeout(check.url, {
      method: "POST",
      headers: rpcHeaders,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    let initJson = null, listJson = null;
    try { initJson = JSON.parse(initRes.text); } catch {}
    try { listJson = JSON.parse(listRes.text); } catch {}
    const report = evaluateMcpPreflight({
      url: check.url,
      initStatus: initRes.status,
      initJson,
      initRaw: initRes.text,
      listStatus: listRes.status,
      listJson,
      listRaw: listRes.text,
      headers: initRes.headers,
    });
    console.log(JSON.stringify(wantSarif ? toSarif(check.url, report) : { target: check.url, ...report }, null, 2));
    process.exit(report.ok ? 0 : 1);
  }

  if (cmd === "badge") {
    const badge = generateBadge(check.url, methodArg || "Run in ToolBench");
    console.log(JSON.stringify(badge, null, 2));
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}`);
  process.exit(2);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((err) => {
    console.error(err.message);
    process.exit(1);
  });
}
