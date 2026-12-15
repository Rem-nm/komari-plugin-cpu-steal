export interface PluginConfig {
  ingestToken: string;
  retentionHours: number;
  staleSeconds: number;
  minReportIntervalSeconds: number;
  maxNodes: number;
  maxReportsPerSecond: number;
  warnThreshold: number;
  highThreshold: number;
  activeWarnThreshold: number;
  activeHighThreshold: number;
  aliasMap: Record<string, string>;
}

function clampNumber(raw: unknown, fallback: number, min: number, max: number): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

export function parseAliasMap(raw: unknown): Record<string, string> {
  if (!raw) return {};
  if (typeof raw === "object" && !Array.isArray(raw)) {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      const key = String(k).trim();
      const val = String(v ?? "").trim();
      if (key && val) out[key] = val;
    }
    return out;
  }
  const text = String(raw).trim();
  if (!text) return {};
  if (text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parseAliasMap(parsed);
      }
    } catch {
      // Fallback to key=value parsing
    }
  }
  const out: Record<string, string> = {};
  for (const part of text.split(/[\r\n,;]+/)) {
    const line = part.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const alias = line.slice(0, eq).trim();
    const uuid = line.slice(eq + 1).trim();
    if (alias && uuid) {
      out[alias] = uuid;
    }
  }
  return out;
}

export function parsePluginConfig(raw: Record<string, unknown> | null | undefined): PluginConfig {
  const src = raw && typeof raw === "object" ? raw : {};
  const warnThreshold = clampNumber(src.warn_threshold, 2.0, 0.1, 100);
  const highThreshold = Math.max(warnThreshold, clampNumber(src.high_threshold, 5.0, 0.1, 100));
  const activeWarnThreshold = clampNumber(src.active_warn_threshold, 15.0, 1.0, 100);
  const activeHighThreshold = Math.max(
    activeWarnThreshold,
    clampNumber(src.active_high_threshold, 25.0, 1.0, 100),
  );

  return {
    ingestToken: typeof src.ingest_token === "string" ? src.ingest_token.trim() : "",
    retentionHours: Math.round(clampNumber(src.retention_hours, 72, 1, 720)),
    staleSeconds: Math.round(clampNumber(src.stale_seconds, 120, 15, 3600)),
    minReportIntervalSeconds: Math.round(clampNumber(src.min_report_interval_seconds, 5, 1, 300)),
    maxNodes: Math.round(clampNumber(src.max_nodes, 500, 1, 10000)),
    maxReportsPerSecond: Math.round(clampNumber(src.max_reports_per_second, 500, 1, 10000)),
    warnThreshold,
    highThreshold,
    activeWarnThreshold,
    activeHighThreshold,
    aliasMap: parseAliasMap(src.alias_map),
  };
}
