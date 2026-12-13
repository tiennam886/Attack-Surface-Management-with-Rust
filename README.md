# Rust EASM Workbench (v4 — Event Bus + Passive OSINT + Nuclei YAML Scanner)

A lightweight, **Pure-Rust External Attack Surface Management (EASM)** web application with **no login or user management** and **JSON file persistence** (`data/easm_state.json`).

## Features

1. **Asset Discovery & Inventory (Event-Bus + Passive OSINT + Hickory DNS)**
   - **Hybrid / Passive / Active** discovery modes:
     - **Passive Mode**: Concurrent queries to **crt.sh**, **CertSpotter**, **HackerTarget**, **AlienVault OTX**, **AnubisDB**, and **Wayback Machine CDX** (no API keys required).
     - **Active Mode**: Async DNS resolution (`A`, `AAAA`, `CNAME`, `TXT`) via `hickory-resolver` and HTTP technology fingerprinting.
   - **BBOT-style Event Bus (`tokio::sync::mpsc`)**: Supports `quick-discovery`, `tls-exposure`, and `full-audit` presets, regex `blacklist_patterns`, `max_depth`, and RFC1918 private-IP scope filtering.

2. **Continuous Monitoring & Change Detection**
   - Captures point-in-time **Baseline Snapshots** and runs **Drift Detection** to surface newly discovered assets, removed assets, IP changes, newly opened/closed ports, TLS protocol drift, and expiring certificates.

3. **Exposure & Vulnerability Identification + Nuclei YAML Template Scanner**
   - High-speed async TCP port scanning (`RustScan` pattern) and HTTP security header checks (`HSTS`, `CSP`).
   - **Nuclei YAML Template Import & Targeted Scan**:
     - Import standard Nuclei HTTP YAML templates (paste YAML or upload `.yaml`/`.yml` files) directly in the browser; templates are persisted in `data/easm_state.json`.
     - Select one or more imported templates and pick specific domains/subdomains from the inventory (or enter custom targets) to immediately scan for newly disclosed CVEs and exposures.
     - Supports `http`/`requests` blocks, `method`, `path` (`{{BaseURL}}`, `{{RootURL}}`, `{{Hostname}}`), `headers`, `body`, `redirects`, `matchers-condition` (`and`/`or`), and `status`, `word`, `regex` matchers.

## Running Locally

```bash
cargo run --release
```

Open `http://localhost:3000` in your browser. All state (assets, baselines, change events, findings, pipeline runs, and imported Nuclei YAML templates) is automatically loaded from and saved to `data/easm_state.json`.

## Key API Endpoints

- `GET /api/state` — Fetch current EASM JSON state
- `POST /api/state/save` | `POST /api/state/reload` | `POST /api/state/import` — Manage JSON persistence
- `PUT /api/scope` — Update regex blacklist, max depth, and private-IP scope
- `POST /api/pipeline/run` — Execute Event-Bus discovery & exposure pipeline
- `POST /api/monitoring/baseline` | `POST /api/monitoring/drift` — Capture baselines and detect drift
- `POST /api/exposure/scan` — Run port & HTTP posture scan on an asset
- `POST /api/nuclei/templates` — Import Nuclei YAML template(s)
- `DELETE /api/nuclei/templates/:id` — Delete an imported Nuclei template
- `POST /api/nuclei/scan` — Run selected Nuclei templates against selected domains/subdomains
- `PATCH /api/findings/:id` — Update finding status (`open`, `resolved`, `accepted`)
