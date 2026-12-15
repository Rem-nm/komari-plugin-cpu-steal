import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import Module from "node:module";

const scriptPath = path.resolve("dist/script.js");
const code = fs.readFileSync(scriptPath, "utf8");
const baseRequire = Module.createRequire(scriptPath);
const reportPath = "/api/plugin/cpu-steal/v1/report";

function createHarness(initialConfig = {}) {
  const tmpDir = fs.mkdtempSync(path.resolve("dist/komari-cpu-steal-test-"));
  let currentConfig = { ...initialConfig };
  let getConfigCalls = 0;
  const routes = new Map();

  const mockServer = {
    route(method, routePath, handler) {
      routes.set(`${method.toUpperCase()} ${routePath}`, handler);
    },
    async getConfig() {
      getConfigCalls += 1;
      return { ...currentConfig };
    },
  };

  // Load built dist/script.js with mocked `server` module and `__storageDir__`
  const customRequire = (id) => (id === "server" ? mockServer : baseRequire(id));
  const mod = { exports: {} };
  const fn = new Function("require", "module", "exports", "globalThis", "__storageDir__", code);
  fn(customRequire, mod, mod.exports, {}, tmpDir);
  const modExports = mod.exports;

  async function invoke(method, urlPath, { headers = {}, principal, ...request } = {}) {
    const [pathname, qs] = urlPath.split("?");
    const handler = routes.get(`${method.toUpperCase()} ${pathname}`);
    assert.ok(handler, `Route not registered: ${method} ${pathname}`);

    const query = {};
    if (qs) {
      for (const [k, v] of new URLSearchParams(qs).entries()) {
        query[k] = v;
      }
    }

    let statusCode;
    let respBody = null;
    const respHeaders = {};
    const res = {
      Header(k, v) {
        respHeaders[k] = v;
      },
      JSON(codeVal, data) {
        statusCode = codeVal;
        respBody = data;
      },
    };
    const req = {
      method: method.toUpperCase(),
      url: urlPath,
      query,
      headers,
      ...request,
      context: principal ? { principal } : {},
    };
    await handler(req, res);
    assert.ok(statusCode, "Handler must send a response");
    return { status: statusCode, data: respBody, headers: respHeaders };
  }

  async function cleanup() {
    if (modExports?.unload) await modExports.unload();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return {
    tmpDir,
    modExports,
    invoke,
    getConfigCallCount() {
      return getConfigCalls;
    },
    setConfig(next) {
      currentConfig = { ...next };
    },
    cleanup,
  };
}

test("rejects POST when ingest_token is not configured (fail-closed)", async () => {
  const h = createHarness({ ingest_token: "" });
  try {
    await h.modExports.load();
    const res = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer anything" },
      body: JSON.stringify({ uuid: "node-1", steal_pct: 1.2 }),
    });
    assert.equal(res.status, 503);
  } finally {
    await h.cleanup();
  }
});

test("enforces Bearer token auth and supports hot token rotation", async () => {
  const h = createHarness({ ingest_token: "secret-abc-123", min_report_interval_seconds: 1 });
  try {
    await h.modExports.load();

    const ok = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer secret-abc-123" },
      body: JSON.stringify({
        uuid: "node-1",
        name: "vps-89",
        steal_pct: 0.45,
        total_used_pct: 10.0,
        steal_of_active_pct: 4.5,
        boot_steal_pct: 1.5,
        cores: 6,
      }),
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.data.ok, true);
    assert.equal(ok.data.level, "ok");

    const unauth = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer wrong" },
      body: JSON.stringify({ uuid: "node-1", steal_pct: 1.0 }),
    });
    assert.equal(unauth.status, 401);

    // Repeated 401 floods within 5s cooldown must not hammer server.getConfig()
    const callsAfterFirst401 = h.getConfigCallCount();
    for (let i = 0; i < 5; i++) {
      const r = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
        headers: { Authorization: "Bearer wrong-flood" },
        body: JSON.stringify({ uuid: "node-1", steal_pct: 1.0 }),
      });
      assert.equal(r.status, 401);
    }
    assert.equal(h.getConfigCallCount(), callsAfterFirst401);
  } finally {
    await h.cleanup();
  }
});

test("hot token rotation succeeds on first mismatch", async () => {
  const h = createHarness({ ingest_token: "initial-tok", min_report_interval_seconds: 1 });
  try {
    await h.modExports.load();
    h.setConfig({ ingest_token: "rotated-xyz-999", min_report_interval_seconds: 1 });
    const afterRotate = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer rotated-xyz-999" },
      body: JSON.stringify({ uuid: "node-2", steal_pct: 6.2, total_used_pct: 30 }),
    });
    assert.equal(afterRotate.status, 200);
    assert.equal(afterRotate.data.level, "high");
  } finally {
    await h.cleanup();
  }
});

test("blocks path traversal in uuid and resolves alias_map", async () => {
  const h = createHarness({
    ingest_token: "tok-1",
    alias_map: "toyo-host=uuid-toyo-001\nsg-host=uuid-sg-002",
  });
  try {
    await h.modExports.load();

    const bad = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { "X-Steal-Token": "tok-1" },
      body: JSON.stringify({ uuid: "../etc/passwd", steal_pct: 2.0 }),
    });
    assert.equal(bad.status, 400);

    const mapped = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { "X-Steal-Token": "tok-1" },
      body: JSON.stringify({ name: "toyo-host", steal_pct: 0.99, total_used_pct: 3.6, steal_of_active_pct: 27.3 }),
    });
    assert.equal(mapped.status, 200);
    assert.equal(mapped.data.uuid, "uuid-toyo-001");
    assert.equal(mapped.data.level, "high"); // active_pct >= 25% with total_used >= 1%

    const summary = await h.invoke("GET", "/api/plugin/cpu-steal/v1/summary");
    assert.equal(summary.status, 200);
    assert.ok(summary.data.nodes["uuid-toyo-001"]);
    assert.equal(summary.data.nodes["uuid-toyo-001"].steal_pct, 0.99);
    assert.equal(summary.data.nodes["uuid-toyo-001"].level, "high");

    const hist = await h.invoke("GET", "/api/plugin/cpu-steal/v1/history?uuid=uuid-toyo-001&hours=24");
    assert.equal(hist.status, 200);
    assert.equal(hist.data.count, 1);
    assert.equal(hist.data.stats.latest, 0.99);
  } finally {
    await h.cleanup();
  }
});

test("rate limits rapid duplicate reports and restricts health endpoint to admin", async () => {
  const h = createHarness({ ingest_token: "tok-2", min_report_interval_seconds: 10 });
  try {
    await h.modExports.load();
    const first = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer tok-2" },
      body: JSON.stringify({ uuid: "n1", steal_pct: 1.1 }),
    });
    assert.equal(first.status, 200);

    const second = await h.invoke("POST", "/api/plugin/cpu-steal/v1/report", {
      headers: { Authorization: "Bearer tok-2" },
      body: JSON.stringify({ uuid: "n1", steal_pct: 1.2 }),
    });
    assert.equal(second.status, 429);

    const anonHealth = await h.invoke("GET", "/api/plugin/cpu-steal/v1/health");
    assert.equal(anonHealth.status, 403);

    const adminHealth = await h.invoke("GET", "/api/plugin/cpu-steal/v1/health", {
      principal: { type: "user", role: "admin" },
    });
    assert.equal(adminHealth.status, 200);
    assert.equal(adminHealth.data.healthy, true);
    assert.equal(adminHealth.data.tokenConfigured, true);
    assert.equal(adminHealth.data.trackedNodes, 1);
  } finally {
    await h.cleanup();
  }
});

test("built script exports load and unload in CommonJS and standalone Komari runtimes", () => {
  const mod = { exports: {} };
  const globals = {};
  new Function("require", "module", "exports", "globalThis", code)(baseRequire, mod, mod.exports, globals);
  const standalone = {};
  new Function("require", "globalThis", code)(baseRequire, standalone);
  for (const name of ["load", "unload"]) {
    assert.equal(typeof mod.exports[name], "function");
    assert.equal(globals[name], mod.exports[name]);
    assert.equal(typeof standalone[name], "function");
  }
});

async function setupReports(t, config = {}) {
  const h = createHarness({ ingest_token: "report-test", ...config });
  t.after(h.cleanup);
  await h.modExports.load();
  const post = (request) => h.invoke("POST", reportPath, {
    headers: { Authorization: "Bearer report-test" },
    ...request,
  });
  const report = (uuid) => post({ body: { uuid, steal_pct: 1 } });
  const files = () => fs.readdirSync(path.join(h.tmpDir, "history")).sort();
  const health = async () => (await h.invoke("GET", "/api/plugin/cpu-steal/v1/health", {
    principal: { type: "user", role: "admin" },
  })).data;
  return { ...h, post, report, files, health };
}

test("node cap rejects new nodes without changing storage and lets existing nodes report", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const h = await setupReports(t, { max_nodes: 2 });
  assert.equal((await h.report("one")).status, 200);
  assert.equal((await h.report("two")).status, 200);
  const rejected = await h.report("three");
  assert.equal(rejected.status, 429);
  assert.match(rejected.data.error, /capacity/i);
  assert.deepEqual(h.files(), ["one.jsonl", "two.jsonl"]);
  const summary = await h.invoke("GET", "/api/plugin/cpu-steal/v1/summary");
  assert.deepEqual(Object.keys(summary.data.nodes), ["one", "two"]);
  now += 5000;
  assert.equal((await h.report("one")).status, 200);
  assert.equal((await h.health()).occupiedSlots, 2);
});

test("retained history reserves capacity across restarts until compaction expires it", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const h = await setupReports(t, { max_nodes: 1, retention_hours: 72 });
  assert.equal((await h.report("old")).status, 200);
  await h.modExports.unload();
  now += 25 * 3600_000;
  await h.modExports.load();
  const health = await h.health();
  assert.equal(health.trackedNodes, 0);
  assert.equal(health.occupiedSlots, 1);
  assert.equal((await h.report("new")).status, 429);
  assert.equal((await h.report("old")).status, 200);
  assert.equal((await h.health()).occupiedSlots, 1);
  await h.modExports.unload();
  now += 73 * 3600_000;
  await h.modExports.load();
  assert.equal((await h.report("new")).status, 200);
  assert.deepEqual(h.files(), ["new.jsonl"]);
});

test("lowering the node cap bounds startup restoration without deleting retained history", async (t) => {
  const h = await setupReports(t);
  const defaults = await h.health();
  assert.equal(defaults.maxNodes, 500);
  assert.equal(defaults.maxReportsPerSecond, 500);
  await h.report("one");
  await h.report("two");
  await h.modExports.unload();
  h.setConfig({ ingest_token: "report-test", max_nodes: 1 });
  await h.modExports.load();
  const health = await h.health();
  assert.equal(health.trackedNodes, 1);
  assert.equal(health.occupiedSlots, 2);
  assert.equal((await h.report("three")).status, 429);
  assert.deepEqual(h.files(), ["one.jsonl", "two.jsonl"]);
});

test("raising the node cap restores disk-only samples before caching a new report", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const h = await setupReports(t, { max_nodes: 2 });
  assert.equal((await h.report("a")).status, 200);
  assert.equal((await h.report("b")).status, 200);

  await h.modExports.unload();
  h.setConfig({ ingest_token: "report-test", max_nodes: 1 });
  await h.modExports.load();
  const summary = await h.invoke("GET", "/api/plugin/cpu-steal/v1/summary");
  assert.deepEqual(Object.keys(summary.data.nodes), ["a"]);
  assert.deepEqual(h.files(), ["a.jsonl", "b.jsonl"]);

  h.setConfig({ ingest_token: "report-test", max_nodes: 2 });
  now += 31_000; // Expire the config cache without reloading the store.
  assert.equal((await h.post({ body: { uuid: "b", steal_pct: 3 } })).status, 200);

  const history = "/api/plugin/cpu-steal/v1/history?uuid=b&hours=";
  const recent = await h.invoke("GET", history + "24");
  const disk = await h.invoke("GET", history + "25");
  assert.equal(recent.status, 200);
  assert.equal(disk.status, 200);
  assert.deepEqual(disk.data.points.map((point) => point.steal_pct), [1, 3]);
  assert.deepEqual(recent.data.points, disk.data.points);
  assert.deepEqual(recent.data.stats, disk.data.stats);
  const restored = await h.invoke("GET", "/api/plugin/cpu-steal/v1/summary");
  assert.equal(restored.data.nodes.b.samples_24h, 2);
});

test("unreadable disk-only history keeps its slot until a report can restore it", async (t) => {
  const h = await setupReports(t, { max_nodes: 1 });
  assert.equal((await h.report("a")).status, 200);
  await h.modExports.unload();
  const read = t.mock.method(baseRequire("node:fs"), "readFileSync", () => {
    throw new Error("history unavailable");
  });
  await h.modExports.load();
  assert.equal((await h.report("a")).status, 503);
  read.mock.restore();

  const health = await h.health();
  assert.equal(health.trackedNodes, 0);
  assert.equal(health.occupiedSlots, 1);
  assert.equal((await h.report("a")).status, 200);
  const recent = await h.invoke("GET", "/api/plugin/cpu-steal/v1/history?uuid=a&hours=24");
  assert.equal(recent.data.count, 2);
});

test("unknown capacity blocks new admissions until history can be counted", async (t) => {
  const h = await setupReports(t, { max_nodes: 1 });
  assert.equal((await h.report("one")).status, 200);
  await h.modExports.unload();
  const list = t.mock.method(baseRequire("node:fs"), "readdirSync", () => {
    throw new Error("history listing unavailable");
  });
  const log = t.mock.method(console, "error", () => {});
  await h.modExports.load();
  list.mock.restore();
  log.mock.restore();
  assert.equal((await h.health()).healthy, false);
  assert.equal((await h.report("two")).status, 503);
  assert.deepEqual(h.files(), ["one.jsonl"]);
  await h.modExports.unload();
  await h.modExports.load();
  assert.equal((await h.health()).healthy, true);
  assert.equal((await h.report("two")).status, 429);
});

test("authenticated reports share one rate limit before parsing and recover after one second", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const h = await setupReports(t, { max_reports_per_second: 2 });
  assert.equal((await h.invoke("POST", reportPath)).status, 401);
  assert.equal((await h.report("one")).status, 200);
  assert.equal((await h.report("two")).status, 200);
  now += 999;
  let parsed = false;
  const limited = await h.post({
    json: () => {
      parsed = true;
      return { uuid: "three", steal_pct: 1 };
    },
  });
  assert.equal(limited.status, 429);
  assert.equal(limited.headers["Retry-After"], "1");
  assert.equal(parsed, false);
  assert.deepEqual(h.files(), ["one.jsonl", "two.jsonl"]);
  now += 1;
  assert.equal((await h.report("three")).status, 200);
});

function streamRequest(bytes) {
  return {
    on(event, callback) {
      if (event === "data") {
        callback(bytes.subarray(0, 2048));
        callback(bytes.subarray(2048));
      }
      if (event === "end") callback();
    },
  };
}

test("all body forms enforce the 4096-byte UTF-8 limit including multibyte text", async (t) => {
  const h = await setupReports(t);
  const forms = {
    object: (value) => ({ body: value }),
    json: (value) => ({ json: async () => value }),
    string: (value, text) => ({ body: text }),
    buffer: (value, text) => ({ body: Buffer.from(text) }),
    bytes: (value, text) => ({ body: new TextEncoder().encode(text) }),
    rawString: (value, text) => ({ rawBody: text }),
    rawBytes: (value, text) => ({ rawBody: new TextEncoder().encode(text) }),
    stream: (value, text) => streamRequest(new TextEncoder().encode(text)),
  };
  for (const [uuid, request] of Object.entries(forms)) {
    const value = { uuid, steal_pct: 1, padding: "测".repeat(1300) };
    value.padding += "x".repeat(4096 - Buffer.byteLength(JSON.stringify(value)));
    const oversized = { ...value, padding: value.padding + "x" };
    assert.equal((await h.post(request(oversized, JSON.stringify(oversized)))).status, 413, uuid);
    assert.equal((await h.post(request(value, JSON.stringify(value)))).status, 200, uuid);
  }
  assert.equal(h.files().length, Object.keys(forms).length);
});

test("rejects oversized raw input alongside parsed bodies and handles invalid JSON safely", async (t) => {
  const h = await setupReports(t);
  const body = { uuid: "example", steal_pct: 1 };
  const rawBody = JSON.stringify(body).padEnd(4097);
  assert.equal((await h.post({ body, rawBody })).status, 413);
  const headers = { Authorization: "Bearer report-test", "Content-Length": "4097" };
  assert.equal((await h.post({ headers, body })).status, 413);
  const cyclic = { ...body };
  cyclic.self = cyclic;
  for (const request of [
    { body: cyclic },
    { json: () => cyclic },
    { body: "{" },
    { json: async () => { throw new Error("invalid JSON"); } },
  ]) {
    assert.equal((await h.post(request)).status, 400);
  }
  assert.deepEqual(h.files(), []);
});

test("out-of-order late timestamp keeps 24h and 25h history sorted consistently", async (t) => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const h = await setupReports(t, { max_nodes: 2 });
  assert.equal((await h.post({ body: { uuid: "late-node", steal_pct: 5, ts: now } })).status, 200);
  now += 6_000;
  assert.equal((await h.post({ body: { uuid: "late-node", steal_pct: 2, ts: now - 16_000 } })).status, 200);
  const h24 = (await h.invoke("GET", "/api/plugin/cpu-steal/v1/history?uuid=late-node&hours=24")).data;
  const h25 = (await h.invoke("GET", "/api/plugin/cpu-steal/v1/history?uuid=late-node&hours=25")).data;
  assert.deepEqual(h24.points.map((p) => p.steal_pct), [2, 5]);
  assert.deepEqual(h25.points.map((p) => p.steal_pct), [2, 5]);
  assert.equal(h24.stats.latest, 5);
  assert.equal(h25.stats.latest, 5);
});
