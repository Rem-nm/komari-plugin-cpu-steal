# komari-plugin-cpu-steal

Komari Monitor (`>= 1.5.0`) plugin for ingesting, storing, and serving per-node **CPU Steal (`st`)** metrics and history curves — without modifying Komari Server or `komari-agent`.

## Ecosystem

- **Server Plugin (this repo)**: `Rem-nm/komari-plugin-cpu-steal` — receives and stores per-node `st` metrics, exposes `/api/plugin/cpu-steal/v1/*` REST APIs.
- **Rust Collector Agent**: `Rem-nm/komari-steal-agent` — ultra-lightweight (~1.6 MB binary, `< 1 MB` RAM) Linux `/proc/stat` collector for `x86_64` & `aarch64`.
- **Companion Theme**: `Rem-nm/komari-theme-winter-trio` (`>= 1.1.0`) — auto-detects this plugin, shows `ST` readout on node cards and a standalone `CPU Steal (ST)` chart in node details (silently hidden when plugin is not installed).

## Installation

1. Download `komari-plugin-cpu-steal.zip` from Releases (or build locally with `npm ci && npm run pack`).
2. Upload & enable it in Komari Admin → **Plugins**.
3. Open plugin settings and configure a strong random **`ingest_token`**, then save.
4. Deploy `komari-steal-agent` on each Linux VPS node you want to monitor.

## REST API (`/api/plugin/cpu-steal/v1/`)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/plugin/cpu-steal/v1/report` | `Authorization: Bearer <ingest_token>` | Ingest a node CPU Steal sample |
| `GET` | `/api/plugin/cpu-steal/v1/summary` | Public read-only | All tracked nodes' latest `st`, active share, boot average, 1h/24h stats |
| `GET` | `/api/plugin/cpu-steal/v1/history?uuid=<id>&hours=24` | Public read-only | Bucketed `st` time series (mean + peak band) |
| `GET` | `/api/plugin/cpu-steal/v1/health` | Admin only | Plugin health & storage status |

### Report limits

| Plugin setting | Default | Range | Scope |
| :--- | ---: | :--- | :--- |
| `max_nodes` | 500 | 1–10000 | Nodes in memory or with retained history |
| `max_reports_per_second` | 500 | 1–10000 | Authenticated requests across all nodes per plugin instance, in fixed one-second windows |
| `min_report_interval_seconds` | 5 | 1–300 | Minimum interval between accepted reports for a single node |

At capacity, new nodes receive HTTP 429. Tracked nodes can continue reporting within the rate limits. Retained history still occupies a slot after restart, even if the last sample is older than 24 hours. Startup and hourly compaction release expired slots. Lowering the cap preserves retained history and limits how many nodes are restored into memory on restart. The admin health endpoint reports `occupiedSlots`, `maxNodes` and `maxReportsPerSecond`.

Rate limits return HTTP 429. The global limit applies before body parsing and includes a `Retry-After` header. Reports over 4096 bytes return HTTP 413. For already parsed JSON, the plugin measures the UTF-8 bytes of the serialized value and checks the raw size when available.

## Development

```bash
npm ci
npm run typecheck
npm test
npm run pack
```

## License

MIT
