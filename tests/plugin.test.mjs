import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Module from "node:module";

function createHarness(initialConfig = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "komari-cpu-steal-test-"));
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
  const scriptPath = path.resolve("dist/script.js");
  const code = fs.readFileSync(scriptPath, "utf8");
  const baseRequire = Module.createRequire(scriptPath);
  const customRequire = (id) => (id === "server" ? mockServer : baseRequire(id));

  const prevStorage = globalThis.__storageDir__;
  globalThis.__storageDir__ = tmpDir;

  const mod = { exports: {} };
  const fn = new Function("require", "module", "exports", code);
  fn(customRequire, mod, mod.exports);
  const modExports = mod.exports;

  async function invoke(method, urlPath, { headers = {}, body, principal } = {}) {
    const [pathname, qs] = urlPath.split("?");
    const handler = routes.get(`${method.toUpperCase()} ${pathname}`);
    assert.ok(handler, `Route not registered: ${method} ${pathname}`);

    const query = {};
    if (qs) {
      for (const [k, v] of new URLSearchParams(qs).entries()) {
        query[k] = v;
      }
    }

    let statusCode = 200;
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
      body,
      context: principal ? { principal } : {},
    };
    await handler(req, res);
    return { status: statusCode, data: respBody, headers: respHeaders };
  }

  async function cleanup() {
    if (modExports?.unload) await modExports.unload();
    globalThis.__storageDir__ = prevStorage;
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
