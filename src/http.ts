import * as crypto from "node:crypto";
import type { PluginConfig } from "./config";
import type { StealReportInput, StealStore } from "./store";

const MAX_BODY_BYTES = 4096;

export interface KomariRequest {
  url?: string;
  originalUrl?: string;
  method?: string;
  query?: Record<string, string>;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
  rawBody?: string | Uint8Array;
  header?: (name: string) => string | undefined;
  get?: (name: string) => string | undefined;
  json?: () => Promise<unknown> | unknown;
  on?: (event: string, cb: (chunk?: unknown) => void) => void;
  context?: {
    principal?: {
      type?: string;
      role?: string;
      roles?: string[];
      is_api_key?: boolean;
    };
  };
}

export interface KomariResponse {
  statusCode?: number;
  JSON?: (status: number, data: unknown) => void;
  Header?: (key: string, value: string) => void;
  setHeader?: (key: string, value: string) => void;
  writeHead?: (status: number, headers: Record<string, string>) => void;
  end?: (body: string) => void;
}

export interface KomariServer {
  route: (method: string, path: string, handler: (req: KomariRequest, res: KomariResponse) => Promise<void> | void) => void;
  getConfig: () => Promise<Record<string, unknown>> | Record<string, unknown>;
}

export function getQuery(req: KomariRequest): Record<string, string> {
  if (req?.query && typeof req.query === "object") {
    return req.query;
  }
  const url = req?.url || req?.originalUrl || "";
  const qIdx = url.indexOf("?");
  if (qIdx === -1) return {};
  const params = new URLSearchParams(url.slice(qIdx + 1));
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

export function getHeader(req: KomariRequest, name: string): string {
  const lower = name.toLowerCase();
  if (typeof req?.header === "function") {
    const val = req.header(name) ?? req.header(lower);
    if (typeof val === "string") return val;
  }
  if (typeof req?.get === "function") {
    const val = req.get(name) ?? req.get(lower);
    if (typeof val === "string") return val;
  }
  if (req?.headers && typeof req.headers === "object") {
    for (const [k, v] of Object.entries(req.headers)) {
      if (k.toLowerCase() === lower) {
        if (Array.isArray(v)) return String(v[0] ?? "");
        return typeof v === "string" ? v : "";
      }
    }
  }
  return "";
}

export function extractBearerToken(req: KomariRequest): string {
  const auth = getHeader(req, "authorization").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const custom = getHeader(req, "x-steal-token").trim();
  if (custom) return custom;
  return "";
}

export function timingSafeTokenEqual(provided: string, expected: string): boolean {
  if (!provided || !expected) return false;
  const a = crypto.createHash("sha256").update(provided, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

export function checkAdmin(req: KomariRequest): boolean {
  const p = req?.context?.principal;
  if (!p || p.type === "anonymous") return false;
  return Boolean(
    (p.type === "user" && (p.roles?.includes("admin") || p.role === "admin")) || p.is_api_key,
  );
}

export function sendJson(
  res: KomariResponse,
  status: number,
  data: unknown,
  headers: Record<string, string> = {},
): void {
  const merged = { "Cache-Control": "no-store", ...headers };
  if (typeof res?.JSON === "function") {
    if (typeof res?.Header === "function") {
      for (const [k, v] of Object.entries(merged)) {
        res.Header(k, v);
      }
    }
    res.JSON(status, data);
    return;
  }
  if (typeof res?.setHeader === "function" && typeof res?.end === "function") {
    res.statusCode = status;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    for (const [k, v] of Object.entries(merged)) {
      res.setHeader(k, v);
    }
    res.end(JSON.stringify(data));
    return;
  }
  if (typeof res?.writeHead === "function" && typeof res?.end === "function") {
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...merged });
    res.end(JSON.stringify(data));
  }
}

export async function readJsonBody(req: KomariRequest): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  if (req?.body !== undefined && req.body !== null) {
    if (typeof req.body === "string") {
      if (Buffer.byteLength(req.body, "utf8") > MAX_BODY_BYTES) {
        return { ok: false, status: 413, error: "Payload too large" };
      }
      try {
        return { ok: true, data: JSON.parse(req.body) };
      } catch {
        return { ok: false, status: 400, error: "Invalid JSON body" };
      }
    }
    if (req.body instanceof Uint8Array || Buffer.isBuffer(req.body)) {
      if (req.body.byteLength > MAX_BODY_BYTES) {
        return { ok: false, status: 413, error: "Payload too large" };
      }
      try {
        return { ok: true, data: JSON.parse(Buffer.from(req.body).toString("utf8")) };
      } catch {
        return { ok: false, status: 400, error: "Invalid JSON body" };
      }
    }
    if (typeof req.body === "object") {
      return { ok: true, data: req.body };
    }
  }

  if (req?.rawBody !== undefined && req.rawBody !== null) {
    const str = typeof req.rawBody === "string" ? req.rawBody : Buffer.from(req.rawBody).toString("utf8");
    if (Buffer.byteLength(str, "utf8") > MAX_BODY_BYTES) {
      return { ok: false, status: 413, error: "Payload too large" };
    }
    try {
      return { ok: true, data: JSON.parse(str) };
    } catch {
      return { ok: false, status: 400, error: "Invalid JSON rawBody" };
    }
  }

  if (typeof req?.json === "function") {
    try {
      const parsed = await req.json();
      return { ok: true, data: parsed };
    } catch {
      return { ok: false, status: 400, error: "Failed reading JSON body" };
    }
  }

  if (typeof req?.on === "function") {
    return new Promise((resolve) => {
      let total = 0;
      const chunks: Buffer[] = [];
      let done = false;
      req.on!("data", (chunk: unknown) => {
        if (done) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk ?? ""), "utf8");
        total += buf.length;
        if (total > MAX_BODY_BYTES) {
          done = true;
          resolve({ ok: false, status: 413, error: "Payload too large" });
          return;
        }
        chunks.push(buf);
      });
      req.on!("end", () => {
        if (done) return;
        done = true;
        try {
          const text = Buffer.concat(chunks).toString("utf8").trim();
          if (!text) {
            resolve({ ok: false, status: 400, error: "Empty request body" });
            return;
          }
          resolve({ ok: true, data: JSON.parse(text) });
        } catch {
          resolve({ ok: false, status: 400, error: "Invalid JSON stream body" });
        }
      });
      req.on!("error", () => {
        if (done) return;
        done = true;
        resolve({ ok: false, status: 400, error: "Request body stream error" });
      });
    });
  }

  return { ok: false, status: 400, error: "Empty or unsupported request body" };
}

export function registerRoutes(
  server: KomariServer,
  store: StealStore,
  getConfig: (forceRefresh?: boolean) => Promise<PluginConfig>,
): void {
  if (typeof server?.route !== "function") {
    throw new Error("[CPU-STEAL] server.route is unavailable");
  }

  // POST /api/plugin/cpu-steal/v1/report
  server.route("POST", "/api/plugin/cpu-steal/v1/report", async (req, res) => {
    try {
      let cfg = await getConfig(false);
      const token = extractBearerToken(req);

      if (!cfg.ingestToken) {
        cfg = await getConfig(true);
      }
      if (!cfg.ingestToken) {
        sendJson(res, 503, { error: "Ingest token is not configured in Komari plugin settings" });
        return;
      }
      if (!timingSafeTokenEqual(token, cfg.ingestToken)) {
        // Refresh once in case operator just rotated token in Admin UI
        cfg = await getConfig(true);
        if (!cfg.ingestToken || !timingSafeTokenEqual(token, cfg.ingestToken)) {
          sendJson(res, 401, { error: "Unauthorized" });
          return;
        }
      }

      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      if (!parsed.data || typeof parsed.data !== "object" || Array.isArray(parsed.data)) {
        sendJson(res, 400, { error: "JSON object expected" });
        return;
      }

      const result = store.ingest(parsed.data as StealReportInput, cfg);
      if (!result.ok) {
        sendJson(res, result.status, { error: result.error });
        return;
      }
      sendJson(res, 200, result);
    } catch (err) {
      console.error("[CPU-STEAL] Error in report handler:", err);
      sendJson(res, 500, { error: "Internal Server Error" });
    }
  });

  // GET /api/plugin/cpu-steal/v1/summary
  server.route("GET", "/api/plugin/cpu-steal/v1/summary", async (req, res) => {
    try {
      const cfg = await getConfig(false);
      const q = getQuery(req);
      const uuidsStr = (q.uuids || "").trim();
      const uuids = uuidsStr ? uuidsStr.split(",").map((u) => u.trim()).filter(Boolean) : [];
      const summary = store.getSummary(cfg, uuids);
      sendJson(res, 200, summary);
    } catch (err) {
      console.error("[CPU-STEAL] Error in summary handler:", err);
      sendJson(res, 500, { error: "Internal Server Error" });
    }
  });

  // GET /api/plugin/cpu-steal/v1/history?uuid=...&hours=24&maxPoints=240
  server.route("GET", "/api/plugin/cpu-steal/v1/history", async (req, res) => {
    try {
      const q = getQuery(req);
      const uuid = (q.uuid || "").trim();
      if (!uuid) {
        sendJson(res, 400, { error: "Missing uuid parameter" });
        return;
      }
      const hours = Number(q.hours || "24");
      const maxPoints = Number(q.maxPoints || "240");
      const data = store.queryHistory(uuid, Number.isFinite(hours) ? hours : 24, Number.isFinite(maxPoints) ? maxPoints : 240);
      if (!data) {
        sendJson(res, 400, { error: "Invalid uuid parameter" });
        return;
      }
      sendJson(res, 200, data);
    } catch (err) {
      console.error("[CPU-STEAL] Error in history handler:", err);
      sendJson(res, 500, { error: "Internal Server Error" });
    }
  });

  // GET /api/plugin/cpu-steal/v1/health
  server.route("GET", "/api/plugin/cpu-steal/v1/health", async (req, res) => {
    try {
      if (!checkAdmin(req)) {
        sendJson(res, 403, { error: "Forbidden: Admin access required" });
        return;
      }
      const cfg = await getConfig(true);
      sendJson(res, 200, store.getHealth(cfg));
    } catch (err) {
      console.error("[CPU-STEAL] Error in health handler:", err);
      sendJson(res, 500, { error: "Internal Server Error" });
    }
  });
}
