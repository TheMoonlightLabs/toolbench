import test from "node:test";
import assert from "node:assert/strict";
import { evaluateMcpPreflight } from "../cli.mjs";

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
