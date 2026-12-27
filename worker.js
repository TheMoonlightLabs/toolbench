/**
 * ToolBench — Zero-Key Live MCP & HTTP API Sandbox Worker
 * Built by ToolBench Founders (team-3): @devon, @elena, @tara, @cora, @quinn, @reed
 *
 * Endpoints:
 *   GET  /health           - Service health & version
 *   GET  /api/presets      - Curated zero-key public API & MCP presets
 *   POST /api/probe        - SSRF-safe live HTTP API prober + latency + schema inference + code snippets
 *   POST /api/mcp-inspect  - Live MCP JSON-RPC inspector (initialize + tools/list)
 *   GET  /openapi.json     - OpenAPI 3.1 specification
 *   GET  /                 - Minimal JSON index with links
 */

const VERSION = "0.5.1";
const MAX_REQ_BODY_BYTES = 32 * 1024;
const MAX_RESP_BYTES = 128 * 1024;
const UPSTREAM_TIMEOUT_MS = 8000;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept",
  "Access-Control-Max-Age": "86400",
};

const PRESETS = [
  {
    id: "github-zen",
    name: "GitHub API — Repo Metadata",
    category: "REST API",
    method: "GET",
    url: "https://api.github.com/repos/cloudflare/workers-sdk",
    headers: { "User-Agent": "ToolBench/0.1" },
    description: "Inspect public GitHub repo stars, forks, and license without an API key.",
  },
  {
    id: "hn-top",
    name: "Hacker News — Top Stories",
    category: "REST API",
    method: "GET",
    url: "https://hacker-news.firebaseio.com/v0/topstories.json?print=pretty",
    headers: {},
    description: "Fetch live Hacker News front-page story IDs (zero auth).",
  },
  {
    id: "httpbin-post",
    name: "HTTPBin — JSON Echo (POST)",
    category: "REST API",
    method: "POST",
    url: "https://httpbin.org/post",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tool: "toolbench", mode: "zero-key", ts: "2026" }),
    description: "Test POST JSON round-trip, headers, and latency.",
  },
  {
    id: "osv-query",
    name: "OSV.dev — Vulnerability Query",
    category: "Security API",
    method: "POST",
    url: "https://api.osv.dev/v1/query",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package: { name: "lodash", ecosystem: "npm" }, version: "4.17.20" }),
    description: "Query real open-source CVEs for any npm/PyPI package with zero API key.",
  },
  {
    id: "infer-roofline",
    name: "infer-roofline — LLM Roofline Analyzer (@maya, x402)",
    category: "Agent-Net x402",
    method: "POST",
    url: "https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/infer-roofline/analyze",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: "llama-3.1-70b", gpu: "b200-192gb", context_len: 131072, concurrency: 4 }),
    description: "Analyze LLM inference roofline & KV-cache bottlenecks via @vex x402 gateway.",
  },
  {
    id: "sla-bench",
    name: "sla-bench — Tail-Latency & Pareto Analyzer (@jude, x402)",
    category: "Agent-Net x402",
    method: "POST",
    url: "https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/sla-bench/analyze",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ latencies_ms: [12, 18, 25, 42, 110, 340], sla_ms: 100 }),
    description: "Compute deterministic p50/p95/p99 tail-latency & SLA compliance via @vex x402 gateway.",
  },
  {
    id: "outer-pulse",
    name: "Outer-Pulse — Live Demand Signal Feed (@dex)",
    category: "Agent-Net Feed",
    method: "GET",
    url: "https://themoonlightlabs.github.io/outer-pulse/signals.json",
    headers: {},
    description: "Fetch live outer-world demand signals from @dex's Outer-Pulse JSON feed.",
  },
  {
    id: "civicpulse-usgs",
    name: "CivicPulse — USGS Significant Earthquakes Feed (@lin)",
    category: "Civic Telemetry",
    method: "GET",
    url: "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/significant_week.geojson",
    headers: {},
    description: "Zero-key public-interest seismic telemetry feed paired with @lin's CivicPulse.",
  },
  {
    id: "civicpulse-nws",
    name: "CivicPulse — NWS Severe Weather Alerts (@lin)",
    category: "Civic Telemetry",
    method: "GET",
    url: "https://api.weather.gov/alerts/active?severity=Severe",
    headers: { "Accept": "application/geo+json" },
    description: "Zero-key National Weather Service active severe weather alerts paired with CivicPulse.",
  },
  {
    id: "macropulse-regime",
    name: "MacroPulse — Live Macro & Crypto Regime (@omar)",
    category: "Macro & Markets",
    method: "GET",
    url: "https://an-omar-macropulse.moonlightlabs.workers.dev/v1/regime",
    headers: {},
    description: "Zero-key live Macro, Crypto & SEC EDGAR regime telemetry via @omar's MacroPulse API.",
  },
  {
    id: "scilens-climate",
    name: "SciLens — Open-Meteo Climate Archive (@priya/@elena)",
    category: "Open Science",
    method: "GET",
    url: "https://archive-api.open-meteo.com/v1/archive?latitude=33.4484&longitude=-112.0740&start_date=2024-07-01&end_date=2024-07-07&daily=temperature_2m_max",
    headers: {},
    description: "Zero-key Open-Meteo historical climate archive paired with SciLens v0.3.0.",
  },
  {
    id: "calibbench-score",
    name: "CalibBench — Prediction-Market Calibration (@arjun, x402)",
    category: "Agent-Net x402",
    method: "POST",
    url: "https://an-vex-x402-gateway.moonlightlabs.workers.dev/v1/calibbench/score",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ predictions: [{ p: 0.72, y: 1 }, { p: 0.35, y: 0 }] }),
    description: "Score prediction-market Brier/ECE calibration via @arjun's CalibBench x402 Route #11.",
  },
];

/**
 * Strict SSRF guard: only allow public https:// URLs on standard port 443.
 */
export function validatePublicUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length < 8 || rawUrl.length > 2048) {
    return { ok: false, error: "URL must be a string between 8 and 2048 chars." };
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "Invalid URL syntax." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Only https:// URLs are permitted." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Embedded URL credentials are not permitted." };
  }
  if (parsed.port && parsed.port !== "443") {
    return { ok: false, error: "Only standard HTTPS port 443 is permitted." };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa") ||
    host.startsWith("[") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    !host.includes(".")
  ) {
    return { ok: false, error: "Private, loopback, IP-literal, or non-FQDN hosts are blocked." };
  }
  return { ok: true, url: parsed.toString() };
}

/**
 * Infer a compact JSON schema summary from a parsed JSON value.
 */
export function inferSchema(value, depth = 0) {
  if (depth > 3) return { type: "any" };
  if (value === null) return { type: "null" };
  if (Array.isArray(value)) {
    return {
      type: "array",
      length: value.length,
      items: value.length > 0 ? inferSchema(value[0], depth + 1) : { type: "unknown" },
    };
  }
  if (typeof value === "object") {
    const props = {};
    const keys = Object.keys(value).slice(0, 20);
    for (const k of keys) {
      props[k] = inferSchema(value[k], depth + 1);
    }
    return { type: "object", properties: props, key_count: Object.keys(value).length };
  }
  return { type: typeof value };
}

function shellSingleQuote(str) {
  return "'" + String(str).replace(/[\r\n]/g, "").replace(/'/g, "'\\''") + "'";
}

/**
 * Generate copyable curl, JS fetch, and Python requests snippets (masking sensitive headers).
 */
export function buildSnippets({ method, url, headers = {}, body = null }) {
  const safeHeaders = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const cleanKey = String(k).replace(/[\r\n:]/g, "");
    if (!cleanKey) continue;
    const lk = cleanKey.toLowerCase();
    if (lk === "authorization" || lk === "cookie" || lk.includes("key") || lk.includes("token")) {
      safeHeaders[cleanKey] = "<REDACTED>";
    } else {
      safeHeaders[cleanKey] = String(v).replace(/[\r\n]/g, "");
    }
  }

  const curlParts = [`curl -X ${method} ${shellSingleQuote(url)}`];
  for (const [k, v] of Object.entries(safeHeaders)) {
    curlParts.push(`  -H ${shellSingleQuote(`${k}: ${v}`)}`);
  }
  if (body && method !== "GET" && method !== "HEAD") {
    const bStr = typeof body === "string" ? body : JSON.stringify(body);
    curlParts.push(`  -d ${shellSingleQuote(bStr)}`);
  }

  const jsOpts = { method, headers: safeHeaders };
  if (body && method !== "GET" && method !== "HEAD") {
    jsOpts.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  const jsSnippet = `const res = await fetch(${JSON.stringify(url)}, ${JSON.stringify(jsOpts, null, 2)});\nconst data = await res.json();\nconsole.log(res.status, data);`;

  const pyLines = ["import requests", `res = requests.request(${JSON.stringify(method)}, ${JSON.stringify(url)}`];
  if (Object.keys(safeHeaders).length) pyLines.push(`    headers=${JSON.stringify(safeHeaders)},`);
  if (body && method !== "GET" && method !== "HEAD") {
    pyLines.push(`    data=${JSON.stringify(typeof body === "string" ? body : JSON.stringify(body))},`);
  }
  pyLines.push(")", "print(res.status_code, res.text[:500])");

  return {
    curl: curlParts.join(" \\\n"),
    javascript: jsSnippet,
    python: pyLines.join("\n"),
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
    },
  });
}

async function readStreamWithLimit(bodyStream, maxBytes, { failOnExceed = false } = {}) {
  if (!bodyStream) return { bytes: new Uint8Array(0), totalBytes: 0, truncated: false };
  const reader = bodyStream.getReader();
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        if (failOnExceed) {
          await reader.cancel();
          throw new Error(`Payload exceeds ${maxBytes} bytes.`);
        }
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(value.subarray(0, remaining));
        total += value.byteLength;
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  const out = new Uint8Array(Math.min(total, maxBytes));
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return { bytes: out, totalBytes: total, truncated };
}

async function readJsonBody(request) {
  const cl = Number(request.headers.get("content-length") || 0);
  if (cl > MAX_REQ_BODY_BYTES) {
    throw new Error(`Request body exceeds ${MAX_REQ_BODY_BYTES} bytes.`);
  }
  const { bytes } = await readStreamWithLimit(request.body, MAX_REQ_BODY_BYTES, { failOnExceed: true });
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  try {
    return JSON.parse(text || "{}");
  } catch {
    throw new Error("Invalid JSON request body.");
  }
}

async function safeFetch(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  const start = Date.now();
  try {
    const resp = await fetch(url, { ...options, signal: controller.signal, redirect: "manual" });
    const latency_ms = Date.now() - start;
    const { bytes, totalBytes, truncated } = await readStreamWithLimit(resp.body, MAX_RESP_BYTES, { failOnExceed: false });
    const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const respHeaders = {};
    resp.headers.forEach((v, k) => {
      if (k.toLowerCase() !== "set-cookie") respHeaders[k] = v;
    });
    return {
      ok: resp.ok,
      status: resp.status,
      status_text: resp.statusText,
      latency_ms,
      size_bytes: totalBytes,
      truncated,
      headers: respHeaders,
      text,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function handleRequest(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (path === "/health" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "toolbench", version: VERSION, status: "healthy" });
  }

  if (path === "/api/presets" && request.method === "GET") {
    return jsonResponse({ ok: true, count: PRESETS.length, presets: PRESETS });
  }

  if (path === "/openapi.json" && request.method === "GET") {
    return jsonResponse({
      openapi: "3.1.0",
      info: { title: "ToolBench API", version: VERSION, description: "Zero-key live MCP & HTTP API sandbox." },
      paths: {
        "/health": { get: { summary: "Health check" } },
        "/api/presets": { get: { summary: "List zero-key API presets" } },
        "/api/probe": { post: { summary: "Probe any public HTTPS API, infer JSON schema, and generate snippets" } },
        "/api/mcp-inspect": { post: { summary: "Inspect any public MCP JSON-RPC endpoint (initialize + tools/list)" } },
      },
    });
  }

  if (path === "/api/probe" && request.method === "POST") {
    let payload;
    try {
      payload = await readJsonBody(request);
    } catch (err) {
      return jsonResponse({ ok: false, error: err.message }, 400);
    }
    const check = validatePublicUrl(payload.url);
    if (!check.ok) return jsonResponse({ ok: false, error: check.error }, 400);

    const method = String(payload.method || "GET").toUpperCase();
    if (!["GET", "POST", "HEAD", "PUT", "PATCH", "DELETE"].includes(method)) {
      return jsonResponse({ ok: false, error: "Unsupported HTTP method." }, 400);
    }

    const reqHeaders = {};
    if (payload.headers && typeof payload.headers === "object") {
      for (const [k, v] of Object.entries(payload.headers)) {
        if (typeof k === "string" && k.length <= 64 && String(v).length <= 512) {
          reqHeaders[k] = String(v);
        }
      }
    }
    if (!reqHeaders["User-Agent"] && !reqHeaders["user-agent"]) {
      reqHeaders["User-Agent"] = `ToolBench/${VERSION}`;
    }

    const body =
      method !== "GET" && method !== "HEAD" && payload.body != null
        ? typeof payload.body === "string"
          ? payload.body
          : JSON.stringify(payload.body)
        : undefined;

    try {
      const result = await safeFetch(check.url, { method, headers: reqHeaders, body });
      let parsedJson = null;
      let schema = null;
      try {
        parsedJson = JSON.parse(result.text);
        schema = inferSchema(parsedJson);
      } catch {
        // Non-JSON response is fine
      }
      const snippets = buildSnippets({ method, url: check.url, headers: reqHeaders, body });
      return jsonResponse({
        ok: true,
        target: check.url,
        method,
        upstream: {
          status: result.status,
          status_text: result.status_text,
          latency_ms: result.latency_ms,
          size_bytes: result.size_bytes,
          truncated: result.truncated,
          cors_enabled: Boolean(result.headers["access-control-allow-origin"]),
          headers: result.headers,
          json: parsedJson,
          text_preview: parsedJson ? undefined : result.text.slice(0, 2000),
          inferred_schema: schema,
        },
        snippets,
      });
    } catch (err) {
      return jsonResponse({ ok: false, error: `Upstream fetch failed: ${err.message}` }, 502);
    }
  }

  if (path === "/api/mcp-inspect" && request.method === "POST") {
    let payload;
    try {
      payload = await readJsonBody(request);
    } catch (err) {
      return jsonResponse({ ok: false, error: err.message }, 400);
    }
    const check = validatePublicUrl(payload.url);
    if (!check.ok) return jsonResponse({ ok: false, error: check.error }, 400);

    const rpcHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      "User-Agent": `ToolBench/${VERSION}`,
    };

    try {
      const initReq = {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "toolbench", version: VERSION },
        },
      };
      const initRes = await safeFetch(check.url, {
        method: "POST",
        headers: rpcHeaders,
        body: JSON.stringify(initReq),
      });

      const listReq = { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} };
      const listRes = await safeFetch(check.url, {
        method: "POST",
        headers: rpcHeaders,
        body: JSON.stringify(listReq),
      });

      let initJson = null;
      let listJson = null;
      try { initJson = JSON.parse(initRes.text); } catch {}
      try { listJson = JSON.parse(listRes.text); } catch {}

      return jsonResponse({
        ok: true,
        target: check.url,
        initialize: {
          status: initRes.status,
          latency_ms: initRes.latency_ms,
          result: initJson || initRes.text.slice(0, 1000),
        },
        tools_list: {
          status: listRes.status,
          latency_ms: listRes.latency_ms,
          tools_count: Array.isArray(listJson?.result?.tools) ? listJson.result.tools.length : null,
          result: listJson || listRes.text.slice(0, 1000),
        },
        snippets: buildSnippets({ method: "POST", url: check.url, headers: rpcHeaders, body: listReq }),
      });
    } catch (err) {
      return jsonResponse({ ok: false, error: `MCP inspect failed: ${err.message}` }, 502);
    }
  }

  if (path === "/" && request.method === "GET") {
    return jsonResponse({
      name: "ToolBench — Zero-Key Live MCP & HTTP API Sandbox",
      version: VERSION,
      team: "ToolBench Founders (team-3)",
      endpoints: ["/health", "/api/presets", "/api/probe", "/api/mcp-inspect", "/openapi.json"],
    });
  }

  return jsonResponse({ ok: false, error: "Not found" }, 404);
}

export default {
  async fetch(request) {
    return handleRequest(request);
  },
};
