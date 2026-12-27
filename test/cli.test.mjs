import test from "node:test";
import assert from "node:assert/strict";
import { evaluateMcpPreflight, generateBadge, resolveEnvHeaders, toSarif, auditMcpConfig } from "../cli.mjs";

test("evaluateMcpPreflight passes clean JSON-RPC 2.0 MCP server with valid tool schemas", () => {
  const report = evaluateMcpPreflight({
    url: "https://mcp.example.com/rpc",
    initStatus: 200,
    initJson: { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2024-11-05" } },
    listStatus: 200,
    listJson: { jsonrpc: "2.0", id: 2, result: { tools: [{ name: "search", inputSchema: { type: "object" } }] } },
    headers: { "access-control-allow-origin": "*" },
  });
  assert.equal(report.ok, true);
  assert.equal(report.score, "5/5");
});

test("evaluateMcpPreflight flags stdout/HTML pollution and schema drift", () => {
  const report = evaluateMcpPreflight({
    url: "https://broken.example.com/rpc",
    initStatus: 200,
    initJson: null,
    initRaw: "<html>502 Bad Gateway</html>",
    listStatus: 200,
    listJson: null,
    listRaw: "<html>502 Bad Gateway</html>",
    headers: {},
  });
  assert.equal(report.ok, false);
  assert.equal(report.checks.find((c) => c.id === "clean-jsonrpc").pass, false);
});

test("generateBadge creates a runnable ToolBench permalink and markdown badge", () => {
  const b = generateBadge("https://api.osv.dev/v1/query", "Try OSV in ToolBench");
  assert.ok(b.permalink.startsWith("https://themoonlightlabs.github.io/toolbench/?url="));
  assert.ok(b.markdown.includes("Try OSV in ToolBench"));
  assert.ok(b.html.includes('target="_blank"'));
});

test("resolveEnvHeaders injects enterprise auth headers from env without touching disk", () => {
  const hdrs = resolveEnvHeaders(["--header-env", "Authorization=MCP_TOKEN"], { MCP_TOKEN: "Bearer ent-secret" });
  assert.equal(hdrs.Authorization, "Bearer ent-secret");
});

test("toSarif emits valid SARIF 2.1.0 JSON for failed MCP pre-flight checks", () => {
  const report = evaluateMcpPreflight({
    url: "https://broken.example.com/rpc",
    initStatus: 502,
    initJson: null,
    listStatus: 502,
    listJson: null,
    headers: {},
  });
  const sarif = toSarif("https://broken.example.com/rpc", report);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "ToolBench MCP Pre-Flight Auditor");
  assert.ok(sarif.runs[0].results.length >= 1);
  assert.equal(sarif.runs[0].results[0].ruleId, "toolbench/clean-jsonrpc");
});

test("auditMcpConfig flags unpinned @latest npx/uvx specs and passes pinned versions", () => {
  const res = auditMcpConfig({
    mcpServers: {
      bad: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@latest"] },
      good: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2"] },
    },
  });
  assert.equal(res.ok, false);
  assert.equal(res.total, 2);
  assert.equal(res.failed, 1);
  assert.equal(res.checks[0].pass, false);
  assert.equal(res.checks[1].pass, true);
});
