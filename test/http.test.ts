import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { dbPath, editScope, globalScope, saveServers } from "../src/policy.ts";
import { Store } from "../src/store.ts";

const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));

test("a real `holdline run` process relays to a Streamable HTTP upstream (stdio front, HTTP back)", { timeout: 30_000 }, async () => {
  const home = mkdtempSync(join(tmpdir(), "holdline-test-http-"));
  process.env.HOLDLINE_HOME = home;
  const up = new Server({ name: "web", version: "1" }, { capabilities: { tools: {} } });
  up.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: "search", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }] }));
  up.setRequestHandler(CallToolRequestSchema, async () => ({ content: [{ type: "text", text: "results" }] }));
  const serverTransport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID() });
  await up.connect(serverTransport);
  const http = createServer((req, res) => void serverTransport.handleRequest(req, res));
  await new Promise<void>((r) => http.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(http.address() as any).port}/mcp`;

  saveServers({ web: { name: "web", transport: "http", url } });
  const store = new Store(dbPath());
  editScope(store, globalScope(), (d) => { d.clients = { "test-client": { start: "empty" } }; d.servers = { web: { local: true, results: ["untrusted"] } }; });

  const client = new Client({ name: "test-client", version: "1" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: ["--disable-warning=ExperimentalWarning", cli, "run", "--server", "web"],
    env: { ...getDefaultEnvironment(), HOLDLINE_HOME: home, HOLDLINE_AUTO_DENY: "1" }, stderr: "inherit",
  }));
  assert.equal((await client.listTools()).tools[0].name, "search");
  const res: any = await client.callTool({ name: "search", arguments: { q: "x" } });
  assert.equal(res.content[0].text, "results", "a server marked local-only passes");
  assert.deepEqual(store.tx(() => store.exposure(store.liveTasks()[0].id)), ["untrusted"], "labels written by the relay process");
  await client.close();
  http.closeAllConnections();
  http.close();
  store.close();
});
