import * as fs from "node:fs";
import * as path from "node:path";
import manifest from "../komari-plugin.json";
import type { PluginConfig } from "./config";

export const PLUGIN_VERSION: string = manifest.version || "0.1.0";

export type StealLevel = "ok" | "warn" | "high";

export interface StealReportInput {
  uuid?: string;
  name?: string;
  ts?: number;
  steal_pct: number;
  total_used_pct?: number;
  steal_of_active_pct?: number;
  boot_steal_pct?: number;
  boot_steal_of_active_pct?: number;
  cores?: number;
  interval_sec?: number;
  agent_version?: string;
}

export interface StoredSample {
  ts: number;
  st: number;
  act: number;
  cpu: number;
  bst: number;
  bact: number;
}

export interface LatestNodeSnapshot {
  uuid: string;
  name: string;
  ts: number;
  steal_pct: number;
  total_used_pct: number;
  steal_of_active_pct: number;
  boot_steal_pct: number;
  boot_steal_of_active_pct: number;
  cores: number;
  interval_sec: number;
  agent_version: string;
}

export interface NodeSummaryItem {
  uuid: string;
  name: string;
  steal_pct: number;
  total_used_pct: number;
  steal_of_active_pct: number;
  boot_steal_pct: number;
  boot_steal_of_active_pct: number;
  cores: number;
  level: StealLevel;
  stale: boolean;
  updated_at: string;
  avg_1h: number;
  max_1h: number;
  avg_24h: number;
  max_24h: number;
  samples_24h: number;
}

export interface HistoryPoint {
  ts: number;
  steal_pct: number;
  steal_max: number;
  active_pct: number;
  cpu_pct: number;
}

export interface HistoryResponse {
  schemaVersion: number;
  uuid: string;
  hours: number;
  count: number;
  stats: {
    avg: number;
    max: number;
    min: number;
    latest: number | null;
  };
  points: HistoryPoint[];
}

const NODE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const MAX_MEM_SAMPLES_PER_NODE = 18000;
const HOUR_MS = 3600 * 1000;
const DAY_MS = 24 * HOUR_MS;

export function isValidNodeId(id: string): boolean {
  if (!id || !NODE_ID_RE.test(id)) return false;
  if (id.includes("..")) return false;
  return true;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function clampPct(raw: unknown, fallback = 0): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  if (n < 0) return 0;
  if (n > 100) return 100;
  return round2(n);
}

export function evaluateLevel(
  stealPct: number,
  activePct: number,
  totalUsedPct: number,
  cfg: PluginConfig,
): StealLevel {
  const activeMeaningful = totalUsedPct >= 1.0;
  if (stealPct >= cfg.highThreshold || (activeMeaningful && activePct >= cfg.activeHighThreshold)) {
    return "high";
  }
  if (stealPct >= cfg.warnThreshold || (activeMeaningful && activePct >= cfg.activeWarnThreshold)) {
    return "warn";
  }
  return "ok";
}

export class StealStore {
  readonly storageDir: string;
  readonly historyDir: string;
  readonly startedAt: string;
  private latest = new Map<string, LatestNodeSnapshot>();
  private recent24h = new Map<string, StoredSample[]>();
  private lastAcceptedAt = new Map<string, number>();
  // Retained files outside the in-memory summary still occupy node slots.
  private diskOnlyNodes: Set<string> | null = new Set();
  private writable = false;

  constructor(storageDir: string) {
    this.storageDir = storageDir;
    this.historyDir = path.join(storageDir, "history");
    this.startedAt = new Date().toISOString();
  }

  init(cfg: PluginConfig): boolean {
    try {
      fs.mkdirSync(this.historyDir, { recursive: true });
      const probe = path.join(this.storageDir, ".write-probe");
      fs.writeFileSync(probe, String(Date.now()), "utf8");
      fs.unlinkSync(probe);
      this.writable = true;
      this.compact(cfg);
    } catch (err) {
      console.error("[CPU-STEAL] Storage init failed:", err);
      this.writable = false;
    }
    return this.writable;
  }

  isWritable(): boolean {
    return this.writable;
  }

  private historyFile(nodeId: string): string {
    return path.join(this.historyDir, `${nodeId}.jsonl`);
  }

  private restoreNode(nodeId: string, samples: StoredSample[], cutoff24h: number): void {
    const last = samples[samples.length - 1];
    if (!last || last.ts < cutoff24h) return;
    const recent = samples.slice(-MAX_MEM_SAMPLES_PER_NODE).filter((s) => s.ts >= cutoff24h);
    this.recent24h.set(nodeId, recent);
    this.latest.set(nodeId, {
      uuid: nodeId,
      name: nodeId,
      ts: last.ts,
      steal_pct: last.st,
      total_used_pct: last.cpu,
      steal_of_active_pct: last.act,
      boot_steal_pct: last.bst,
      boot_steal_of_active_pct: last.bact,
      cores: 0,
      interval_sec: 0,
      agent_version: "",
    });
  }

  private readSamplesFromFile(filePath: string, sinceMs: number): StoredSample[] | null {
    let content: string;
    try {
      content = fs.readFileSync(filePath, "utf8");
    } catch {
      return null;
    }
    const out: StoredSample[] = [];
    for (const line of content.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const obj = JSON.parse(trimmed);
        const ts = Number(obj.ts);
        if (!Number.isFinite(ts) || ts < sinceMs) continue;
        out.push({
          ts,
          st: clampPct(obj.st),
          act: clampPct(obj.act),
          cpu: clampPct(obj.cpu),
          bst: clampPct(obj.bst),
          bact: clampPct(obj.bact),
        });
      } catch {
        // Ignore malformed line
      }
    }
    out.sort((a, b) => a.ts - b.ts);
    return out;
  }

  resolveNodeId(input: StealReportInput, cfg: PluginConfig): string | null {
    const rawUuid = typeof input.uuid === "string" ? input.uuid.trim() : "";
    if (rawUuid) {
      return isValidNodeId(rawUuid) ? rawUuid : null;
    }
    const rawName = typeof input.name === "string" ? input.name.trim() : "";
    if (rawName) {
      const mapped = cfg.aliasMap[rawName];
      if (mapped && isValidNodeId(mapped)) return mapped;
      const normalized = rawName.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[^A-Za-z0-9]+/, "");
      return isValidNodeId(normalized) ? normalized : null;
    }
    return null;
  }

  ingest(
    input: StealReportInput,
    cfg: PluginConfig,
    nowMs = Date.now(),
  ): { ok: true; uuid: string; level: StealLevel; server_ts: number } | { ok: false; status: number; error: string } {
    const nodeId = this.resolveNodeId(input, cfg);
    if (!nodeId) {
      return { ok: false, status: 400, error: "Invalid or missing node uuid/name" };
    }
    if (typeof input.steal_pct !== "number" || !Number.isFinite(input.steal_pct)) {
      return { ok: false, status: 400, error: "Missing numeric steal_pct" };
    }

    const lastAccepted = this.lastAcceptedAt.get(nodeId) ?? 0;
    const minGapMs = cfg.minReportIntervalSeconds * 1000;
    if (lastAccepted > 0 && nowMs - lastAccepted < minGapMs) {
      return { ok: false, status: 429, error: "Report rate limit exceeded for node" };
    }

    // Clamp client timestamp within +-5 minutes of server clock to avoid clock-skew corruption
    let ts = typeof input.ts === "number" && Number.isFinite(input.ts) ? Math.round(input.ts) : nowMs;
    if (ts < 1e12) ts = ts * 1000; // accept seconds if sent
    if (Math.abs(ts - nowMs) > 5 * 60 * 1000) {
      ts = nowMs;
    }

    const stealPct = clampPct(input.steal_pct);
    const totalUsedPct = clampPct(input.total_used_pct, 0);
    const activePct =
      typeof input.steal_of_active_pct === "number" && Number.isFinite(input.steal_of_active_pct)
        ? clampPct(input.steal_of_active_pct)
        : totalUsedPct > 0
          ? clampPct((stealPct * 100) / totalUsedPct)
          : 0;
    const bootStealPct = clampPct(input.boot_steal_pct, 0);
    const bootActivePct = clampPct(input.boot_steal_of_active_pct, 0);
    const cores = Number.isFinite(Number(input.cores)) ? Math.max(0, Math.min(4096, Math.round(Number(input.cores)))) : 0;
    const intervalSec = Number.isFinite(Number(input.interval_sec))
      ? Math.max(0, Math.min(86400, Math.round(Number(input.interval_sec))))
      : 0;
    const name = typeof input.name === "string" && input.name.trim() ? input.name.trim().slice(0, 80) : nodeId;
    const agentVersion =
      typeof input.agent_version === "string" ? input.agent_version.trim().slice(0, 32) : "";

    const snapshot: LatestNodeSnapshot = {
      uuid: nodeId,
      name,
      ts,
      steal_pct: stealPct,
      total_used_pct: totalUsedPct,
      steal_of_active_pct: activePct,
      boot_steal_pct: bootStealPct,
      boot_steal_of_active_pct: bootActivePct,
      cores,
      interval_sec: intervalSec,
      agent_version: agentVersion,
    };

    const sample: StoredSample = {
      ts,
      st: stealPct,
      act: activePct,
      cpu: totalUsedPct,
      bst: bootStealPct,
      bact: bootActivePct,
    };

    const cutoff24h = nowMs - DAY_MS;
    let list = this.recent24h.get(nodeId) ?? [];
    if (!this.latest.has(nodeId)) {
      if (this.diskOnlyNodes === null) {
        return { ok: false, status: 503, error: "Node capacity unavailable" };
      }
      const reserved = this.diskOnlyNodes.has(nodeId);
      const memoryFull = this.latest.size >= cfg.maxNodes;
      const allSlotsUsed = this.latest.size + this.diskOnlyNodes.size >= cfg.maxNodes;
      if (memoryFull || (!reserved && allSlotsUsed)) {
        return { ok: false, status: 429, error: "Node capacity reached" };
      }
      if (reserved) {
        const recent = this.readSamplesFromFile(this.historyFile(nodeId), cutoff24h);
        if (recent === null) {
          return { ok: false, status: 503, error: "Node history unavailable" };
        }
        list = recent;
        this.diskOnlyNodes.delete(nodeId);
      }
    }

    this.latest.set(nodeId, snapshot);
    this.lastAcceptedAt.set(nodeId, nowMs);

    const prevLast = list.length > 0 ? list[list.length - 1] : null;
    list.push(sample);
    if (prevLast && sample.ts < prevLast.ts) {
      list.sort((a, b) => a.ts - b.ts);
    }
    while (list.length > 0 && list[0].ts < cutoff24h) {
      list.shift();
    }
    if (list.length > MAX_MEM_SAMPLES_PER_NODE) {
      list.splice(0, list.length - MAX_MEM_SAMPLES_PER_NODE);
    }
    this.recent24h.set(nodeId, list);

    if (this.writable) {
      try {
        fs.appendFileSync(this.historyFile(nodeId), JSON.stringify(sample) + "\n", "utf8");
      } catch (err) {
        console.error(`[CPU-STEAL] Failed appending history for ${nodeId}:`, err);
      }
    }

    const level = evaluateLevel(stealPct, activePct, totalUsedPct, cfg);
    return { ok: true, uuid: nodeId, level, server_ts: nowMs };
  }

  getSummary(cfg: PluginConfig, uuidsFilter: string[] = [], nowMs = Date.now()) {
    const filterSet = uuidsFilter.length > 0 ? new Set(uuidsFilter) : null;
    const staleMs = cfg.staleSeconds * 1000;
    const cutoff1h = nowMs - HOUR_MS;
    const cutoff24h = nowMs - DAY_MS;

    const nodes: Record<string, NodeSummaryItem> = {};
    for (const [uuid, snap] of this.latest.entries()) {
      if (filterSet && !filterSet.has(uuid)) continue;
      const samples = this.recent24h.get(uuid) ?? [];
      let sum1h = 0;
      let cnt1h = 0;
      let max1h = 0;
      let sum24h = 0;
      let cnt24h = 0;
      let max24h = 0;

      for (const s of samples) {
        if (s.ts >= cutoff24h) {
          sum24h += s.st;
          cnt24h += 1;
          if (s.st > max24h) max24h = s.st;
          if (s.ts >= cutoff1h) {
            sum1h += s.st;
            cnt1h += 1;
            if (s.st > max1h) max1h = s.st;
          }
        }
      }

      const stale = nowMs - snap.ts > staleMs;
      nodes[uuid] = {
        uuid,
        name: snap.name,
        steal_pct: snap.steal_pct,
        total_used_pct: snap.total_used_pct,
        steal_of_active_pct: snap.steal_of_active_pct,
        boot_steal_pct: snap.boot_steal_pct,
        boot_steal_of_active_pct: snap.boot_steal_of_active_pct,
        cores: snap.cores,
        level: evaluateLevel(snap.steal_pct, snap.steal_of_active_pct, snap.total_used_pct, cfg),
        stale,
        updated_at: new Date(snap.ts).toISOString(),
        avg_1h: cnt1h > 0 ? round2(sum1h / cnt1h) : snap.steal_pct,
        max_1h: cnt1h > 0 ? round2(max1h) : snap.steal_pct,
        avg_24h: cnt24h > 0 ? round2(sum24h / cnt24h) : snap.steal_pct,
        max_24h: cnt24h > 0 ? round2(max24h) : snap.steal_pct,
        samples_24h: cnt24h,
      };
    }

    return {
      schemaVersion: 1,
      pluginVersion: PLUGIN_VERSION,
      generatedAt: new Date(nowMs).toISOString(),
      thresholds: {
        warn: cfg.warnThreshold,
        high: cfg.highThreshold,
        activeWarn: cfg.activeWarnThreshold,
        activeHigh: cfg.activeHighThreshold,
        staleSeconds: cfg.staleSeconds,
      },
      nodes,
    };
  }

  queryHistory(uuid: string, hours: number, maxPoints: number, nowMs = Date.now()): HistoryResponse | null {
    if (!isValidNodeId(uuid)) return null;
    const clampedHours = Math.max(1, Math.min(720, Math.round(hours)));
    const clampedMax = Math.max(20, Math.min(600, Math.round(maxPoints)));
    const sinceMs = nowMs - clampedHours * HOUR_MS;

    let raw: StoredSample[];
    const mem = this.recent24h.get(uuid);
    const memCoversWindow =
      clampedHours <= 24 &&
      mem !== undefined &&
      (mem.length < MAX_MEM_SAMPLES_PER_NODE || (mem.length > 0 && mem[0].ts <= sinceMs));
    if (memCoversWindow) {
      raw = mem.filter((s) => s.ts >= sinceMs);
    } else if (this.writable) {
      raw = this.readSamplesFromFile(this.historyFile(uuid), sinceMs) ?? [];
    } else {
      raw = (mem ?? []).filter((s) => s.ts >= sinceMs);
    }

    if (raw.length === 0) {
      return {
        schemaVersion: 1,
        uuid,
        hours: clampedHours,
        count: 0,
        stats: { avg: 0, max: 0, min: 0, latest: null },
        points: [],
      };
    }

    let sum = 0;
    let maxVal = raw[0].st;
    let minVal = raw[0].st;
    for (const s of raw) {
      sum += s.st;
      if (s.st > maxVal) maxVal = s.st;
      if (s.st < minVal) minVal = s.st;
    }
    const latest = raw[raw.length - 1].st;

    let points: HistoryPoint[];
    if (raw.length <= clampedMax) {
      points = raw.map((s) => ({
        ts: s.ts,
        steal_pct: s.st,
        steal_max: s.st,
        active_pct: s.act,
        cpu_pct: s.cpu,
      }));
    } else {
      const span = Math.max(1, raw[raw.length - 1].ts - raw[0].ts);
      const bucketMs = Math.max(1000, Math.ceil(span / clampedMax));
      const buckets = new Map<
        number,
        { tsSum: number; stSum: number; stMax: number; actSum: number; cpuSum: number; n: number }
      >();
      for (const s of raw) {
        const key = Math.floor(s.ts / bucketMs) * bucketMs;
        let b = buckets.get(key);
        if (!b) {
          b = { tsSum: 0, stSum: 0, stMax: 0, actSum: 0, cpuSum: 0, n: 0 };
          buckets.set(key, b);
        }
        b.tsSum += s.ts;
        b.stSum += s.st;
        if (s.st > b.stMax) b.stMax = s.st;
        b.actSum += s.act;
        b.cpuSum += s.cpu;
        b.n += 1;
      }
      points = Array.from(buckets.entries())
        .sort((a, b) => a[0] - b[0])
        .map(([, b]) => ({
          ts: Math.round(b.tsSum / b.n),
          steal_pct: round2(b.stSum / b.n),
          steal_max: round2(b.stMax),
          active_pct: round2(b.actSum / b.n),
          cpu_pct: round2(b.cpuSum / b.n),
        }));
    }

    return {
      schemaVersion: 1,
      uuid,
      hours: clampedHours,
      count: points.length,
      stats: {
        avg: round2(sum / raw.length),
        max: round2(maxVal),
        min: round2(minVal),
        latest: round2(latest),
      },
      points,
    };
  }

  compact(cfg: PluginConfig, nowMs = Date.now()): void {
    const cutoff24h = nowMs - DAY_MS;
    for (const [uuid, list] of this.recent24h.entries()) {
      const kept = list.filter((s) => s.ts >= cutoff24h);
      if (kept.length === 0) {
        this.recent24h.delete(uuid);
      } else {
        this.recent24h.set(uuid, kept);
      }
    }

    const cutoffDisk = nowMs - cfg.retentionHours * HOUR_MS;
    for (const [uuid, snap] of this.latest.entries()) {
      if (snap.ts < cutoffDisk) {
        this.latest.delete(uuid);
        this.recent24h.delete(uuid);
        this.lastAcceptedAt.delete(uuid);
      }
    }

    if (!this.writable) return;
    let entries: string[];
    try {
      entries = fs.readdirSync(this.historyDir).sort();
    } catch (err) {
      // Do not admit new files when the number of retained nodes is unknown.
      this.diskOnlyNodes = null;
      console.error("[CPU-STEAL] Cannot list history directory:", err);
      return;
    }
    this.diskOnlyNodes = new Set();
    for (const file of entries) {
      if (!file.endsWith(".jsonl")) continue;
      const nodeId = file.slice(0, -".jsonl".length);
      if (!isValidNodeId(nodeId)) continue;
      const fullPath = path.join(this.historyDir, file);
      const kept = this.readSamplesFromFile(fullPath, cutoffDisk);
      if (kept === null) {
        // An unreadable history still occupies a slot and must not be deleted.
        if (!this.latest.has(nodeId)) this.diskOnlyNodes.add(nodeId);
        continue;
      }
      const tmpPath = `${fullPath}.tmp`;
      try {
        if (kept.length === 0) {
          fs.unlinkSync(fullPath);
          this.latest.delete(nodeId);
          this.recent24h.delete(nodeId);
          this.lastAcceptedAt.delete(nodeId);
          continue;
        }
        const payload = kept.map((s) => JSON.stringify(s)).join("\n") + "\n";
        fs.writeFileSync(tmpPath, payload, "utf8");
        fs.renameSync(tmpPath, fullPath);
      } catch (err) {
        console.error(`[CPU-STEAL] Compaction failed for ${file}:`, err);
        try {
          if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
      }

      // Reuse the startup compaction scan, including when a legacy store exceeds the cap.
      if (!this.latest.has(nodeId) && this.latest.size < cfg.maxNodes) {
        this.restoreNode(nodeId, kept, cutoff24h);
      }
      if (!this.latest.has(nodeId)) this.diskOnlyNodes.add(nodeId);
    }
  }

  getHealth(cfg: PluginConfig, nowMs = Date.now()) {
    const staleMs = cfg.staleSeconds * 1000;
    let activeNodes = 0;
    for (const snap of this.latest.values()) {
      if (nowMs - snap.ts <= staleMs) activeNodes += 1;
    }
    return {
      schemaVersion: 1,
      pluginVersion: PLUGIN_VERSION,
      healthy: this.writable && this.diskOnlyNodes !== null,
      startedAt: this.startedAt,
      storageDir: this.storageDir,
      tokenConfigured: cfg.ingestToken.length > 0,
      trackedNodes: this.latest.size,
      occupiedSlots: this.diskOnlyNodes === null ? null : this.latest.size + this.diskOnlyNodes.size,
      maxNodes: cfg.maxNodes,
      maxReportsPerSecond: cfg.maxReportsPerSecond,
      activeNodes,
      retentionHours: cfg.retentionHours,
      staleSeconds: cfg.staleSeconds,
    };
  }
}
