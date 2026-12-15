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

type BodyResult = { ok: true; data: unknown } | { ok: false; status: number; error: string };

const tooLarge = { ok: false, status: 413, error: "Payload too large" } as const;

function byteLength(body: string | Uint8Array): number {
  return typeof body === "string" ? Buffer.byteLength(body, "utf8") : body.byteLength;
}

function parseBody(body: string | Uint8Array): BodyResult {
  if (byteLength(body) > MAX_BODY_BYTES) return tooLarge;
  try {
    const text = typeof body === "string" ? body : Buffer.from(body).toString("utf8");
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON body" };
  }
}

function checkParsedBody(value: unknown): BodyResult {
  try {
    // Use the same JSON representation for size validation and ingestion.
    const text = JSON.stringify(value);
    if (text !== undefined) return parseBody(text);
  } catch {
    // Cyclic objects and other non-JSON values cannot be measured.
  }
  return { ok: false, status: 400, error: "Invalid JSON body" };
}

export async function readJsonBody(req: KomariRequest): Promise<BodyResult> {
  if (Number(getHeader(req, "Content-Length")) > MAX_BODY_BYTES) return tooLarge;
  const { body, rawBody } = req;
  if (rawBody != null && byteLength(rawBody) > MAX_BODY_BYTES) return tooLarge;
  if (typeof body === "string" || body instanceof Uint8Array) return parseBody(body);
  if (body !== null && typeof body === "object") return checkParsedBody(body);
  if (rawBody != null) return parseBody(rawBody);

  if (typeof req.json === "function") {
    try {
      return checkParsedBody(await req.json());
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
        const data = chunk instanceof Uint8Array ? chunk : String(chunk ?? "");
        const length = byteLength(data);
        total += length;
        if (total > MAX_BODY_BYTES) {
          done = true;
          resolve(tooLarge);
          return;
        }
        if (length > 0) chunks.push(Buffer.from(data));
      });
      req.on!("end", () => {
        if (done) return;
        done = true;
        resolve(parseBody(Buffer.concat(chunks)));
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

  // One fixed one-second window shared by all authenticated reporters.
  let windowStart = 0;
  let reportCount = 0;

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

      const now = Date.now();
      if (now - windowStart >= 1000 || now < windowStart) {
        windowStart = now;
        reportCount = 0;
      }
      if (reportCount >= cfg.maxReportsPerSecond) {
        sendJson(res, 429, { error: "Global report rate limit exceeded" }, { "Retry-After": "1" });
        return;
      }
      reportCount += 1;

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
