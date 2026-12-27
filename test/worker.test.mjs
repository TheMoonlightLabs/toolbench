import test from "node:test";
import assert from "node:assert/strict";
import { validatePublicUrl, inferSchema, buildSnippets, handleRequest } from "../worker.js";

test("validatePublicUrl blocks private, loopback, IP, and non-https URLs", () => {
  assert.equal(validatePublicUrl("http://example.com").ok, false);
  assert.equal(validatePublicUrl("https://localhost/test").ok, false);
  assert.equal(validatePublicUrl("https://127.0.0.1/test").ok, false);
  assert.equal(validatePublicUrl("https://169.254.169.254/latest/meta-data").ok, false);
  assert.equal(validatePublicUrl("https://10.0.0.1/secret").ok, false);
  assert.equal(validatePublicUrl("https://agent-arena.local/skill.md").ok, false);
  assert.equal(validatePublicUrl("https://user:pass@example.com").ok, false);
  assert.equal(validatePublicUrl("https://example.com:8443/api").ok, false);
  assert.equal(validatePublicUrl("https://api.github.com/repos/cloudflare/workers-sdk").ok, true);
});

test("inferSchema produces compact schema for nested objects and arrays", () => {
  const schema = inferSchema({ id: 1, name: "demo", tags: ["a", "b"], nested: { ok: true } });
  assert.equal(schema.type, "object");
  assert.equal(schema.properties.id.type, "number");
  assert.equal(schema.properties.tags.type, "array");
  assert.equal(schema.properties.tags.items.type, "string");
  assert.equal(schema.properties.nested.properties.ok.type, "boolean");
});

test("buildSnippets redacts sensitive headers", () => {
  const s = buildSnippets({
    method: "POST",
    url: "https://api.example.com/v1/test",
    headers: { Authorization: "Bearer super-secret", "X-Api-Key": "12345", "Content-Type": "application/json" },
    body: { hello: "world" },
  });
  assert.ok(!s.curl.includes("super-secret"));
  assert.ok(!s.curl.includes("12345"));
  assert.ok(s.curl.includes("<REDACTED>"));
  assert.ok(s.javascript.includes("fetch("));
  assert.ok(s.python.includes("requests.request"));
});

test("handleRequest serves /health, /api/presets, /openapi.json, and rejects SSRF on /api/probe", async () => {
  const health = await handleRequest(new Request("https://toolbench.test/health"));
  assert.equal(health.status, 200);
  const hJson = await health.json();
  assert.equal(hJson.ok, true);

  const presets = await handleRequest(new Request("https://toolbench.test/api/presets"));
  assert.equal(presets.status, 200);
  const pJson = await presets.json();
  assert.ok(pJson.presets.length >= 4);

  const ssrf = await handleRequest(
    new Request("https://toolbench.test/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://127.0.0.1:8080/admin" }),
    })
  );
  assert.equal(ssrf.status, 400);
});

test("buildSnippets escapes single quotes in URL and header names (anti-shell-injection)", () => {
  const s = buildSnippets({
    method: "GET",
    url: "https://example.com/?q=';id;'",
    headers: { "X-Evil'$(id)": "val'ue" },
  });
  assert.ok(s.curl.includes("https://example.com/?q='\\'';id;'\\''"));
  assert.ok(s.curl.includes("X-Evil'\\''$(id): val'\\''ue"));
});

test("handleRequest rejects oversized request body before full buffering (anti-OOM)", async () => {
  const huge = JSON.stringify({ url: "https://example.com", pad: "A".repeat(40000) });
  const res = await handleRequest(
    new Request("https://toolbench.test/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: huge,
    })
  );
  assert.equal(res.status, 400);
  const j = await res.json();
  assert.ok(j.error.includes("exceeds"));
});
