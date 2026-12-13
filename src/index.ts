import * as path from "node:path";
import { parsePluginConfig, type PluginConfig } from "./config";
import { registerRoutes, type KomariServer } from "./http";
import { StealStore } from "./store";

declare const __storageDir__: string | undefined;

let storeInstance: StealStore | null = null;
let compactionTimer: ReturnType<typeof setInterval> | null = null;
let cachedConfig: PluginConfig | null = null;
let configFetchedAt = 0;
let lastForceRefreshAt = 0;

const CONFIG_CACHE_TTL_MS = 30_000;
const FORCE_REFRESH_COOLDOWN_MS = 5_000;

function getServer(): KomariServer {
  if (typeof require === "function") {
    return require("server") as KomariServer;
  }
  const g = globalThis as unknown as { require?: (id: string) => unknown };
  if (typeof g.require === "function") {
    return g.require("server") as KomariServer;
  }
  throw new Error("[CPU-STEAL] Komari server module cannot be required");
}

export async function load(): Promise<void> {
  console.log("[CPU-STEAL] Loading plugin...");
  const server = getServer();
  if (!server || typeof server !== "object") {
    throw new Error("[CPU-STEAL] Komari server module is unavailable");
  }
  if (typeof server.route !== "function") {
    throw new Error("[CPU-STEAL] server.route is unavailable");
  }
  if (typeof server.getConfig !== "function") {
    throw new Error("[CPU-STEAL] server.getConfig is unavailable");
  }

  const getConfig = async (forceRefresh = false): Promise<PluginConfig> => {
    const now = Date.now();
    if (cachedConfig) {
      if (!forceRefresh && now - configFetchedAt < CONFIG_CACHE_TTL_MS) {
        return cachedConfig;
      }
      if (forceRefresh && now - lastForceRefreshAt < FORCE_REFRESH_COOLDOWN_MS) {
        return cachedConfig;
      }
    }
    const hadCache = cachedConfig !== null;
    const raw = await server.getConfig();
    cachedConfig = parsePluginConfig(raw);
    configFetchedAt = now;
    if (forceRefresh && hadCache) {
      lastForceRefreshAt = now;
    }
    return cachedConfig;
  };

  const initialCfg = await getConfig(true);
  const storagePath =
    typeof __storageDir__ !== "undefined" && __storageDir__
      ? __storageDir__
      : path.join("data", "plugin-data", "cpu-steal");

  const store = new StealStore(storagePath);
  storeInstance = store;
  const writable = store.init();
  if (!writable) {
    console.error(`[CPU-STEAL] Storage path is not writable: ${storagePath}`);
  }

  registerRoutes(server, store, getConfig);

  store.compact(initialCfg.retentionHours);
  compactionTimer = setInterval(async () => {
    try {
      const cfg = await getConfig(false);
      store.compact(cfg.retentionHours);
    } catch (err) {
      console.error("[CPU-STEAL] Periodic compaction error:", err);
    }
  }, 3600 * 1000);

  console.log(
    `[CPU-STEAL] Plugin loaded successfully (storage=${storagePath}, tokenConfigured=${initialCfg.ingestToken.length > 0})`,
  );
}

export async function unload(): Promise<void> {
  console.log("[CPU-STEAL] Unloading plugin...");
  if (compactionTimer) {
    clearInterval(compactionTimer);
    compactionTimer = null;
  }
  storeInstance = null;
  cachedConfig = null;
  configFetchedAt = 0;
  lastForceRefreshAt = 0;
  console.log("[CPU-STEAL] Plugin unloaded cleanly.");
}
