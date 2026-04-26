# SYSTEM DESIGN

Project: DocSec (Container Security Dashboard)
Date: 2026-04-19

This document is written in system-design style and focuses on architecture views, component interactions, data flow, deployment topology, and detailed module-level design. The structure follows best-practice documentation guidance (multi-view architecture, clear interfaces, and traceable design decisions).

## 4.1 SYSTEM ARCHITECTURE

### 4.1.1 Architectural Style

DocSec uses a containerized, service-oriented architecture composed of:
- Presentation tier: React + TypeScript single-page application (served via Nginx).
- Application tier: Go backend exposing REST APIs and metrics endpoint.
- Security scanning tier: Trivy server and Trivy CLI invocation from backend.
- Observability tier: Prometheus scraping backend metrics and serving query APIs.
- Data persistence tier: Docker volumes for manual reports, Prometheus TSDB, Trivy cache.

This is an operationally simple architecture (single backend service with modular internals), optimized for local/private-network deployment and quick security visibility rather than multi-tenant internet-scale complexity.

### 4.1.2 Context View (System Boundary)

```mermaid
flowchart LR
  U[Security Analyst / DevOps User] --> FE[Frontend UI]
  FE --> BE[Go Backend API]
  BE --> DKR[Docker Engine API]
  BE --> TVS[Trivy Server]
  BE --> NVD[NVD CVE API]
  BE --> PM[(Prometheus Metrics Endpoint)]
  PR[Prometheus] --> BE
  FE --> PR
```

Primary external dependencies:
- Docker Engine socket API for container/image discovery.
- NVD API for missing CVSS enrichment.
- Container registries indirectly through Trivy when scanning images.

### 4.1.3 Container/Deployment View

Runtime services (Docker Compose):
- `frontend`
  - Builds static assets with Vite.
  - Serves UI on Nginx port 80 (mapped to host 3033).
- `backend`
  - Go binary service (port 8081).
  - Mounts Docker socket as read-only.
  - Mounts persistent volume for manual report storage.
  - Includes Trivy CLI binary.
- `trivy`
  - Trivy in server mode on port 8088.
  - Uses dedicated cache volume.
- `prometheus`
  - Scrapes backend `/metrics` every 30s.
  - Stores historical time series in persistent volume.

All services run in an external Docker network (`pangolin`) for cross-service communication.

### 4.1.4 High-Level Component View (Backend Internal)

```mermaid
flowchart TD
  APISRV[api.Server]
  AUTH[Auth Middleware + JWT + Rate Limit]
  DOCKER[dockerclient.Service]
  SCN[scanner.Service]
  PARSER[parser package]
  NVDCLI[nvdclient.Client]
  STORE[store.Store Automated Results]
  MSTORE[store.ManualReportStore]
  MET[metrics.Service]
  SCH[scheduler.Service]

  APISRV --> AUTH
  APISRV --> DOCKER
  APISRV --> SCN
  APISRV --> STORE
  APISRV --> MSTORE
  APISRV --> MET
  SCH --> APISRV
  SCN --> PARSER
  SCN --> NVDCLI
```

Responsibilities:
- `api`: request routing, auth enforcement, CORS policy, API handlers, request logging.
- `scanner`: Trivy command orchestration, input validation, result parsing orchestration, CVSS enrichment integration.
- `parser`: transforms Trivy JSON and CycloneDX documents into normalized in-app types.
- `store`: thread-safe in-memory automated scan store.
- `manual_reports`: state machine for active/saved manual reports with disk persistence.
- `metrics`: Prometheus gauge vectors and rebuild logic from current scan results.
- `scheduler`: interval-based automated scan cycle runner with timeout contexts.
- `dockerclient`: container/image/list references from Docker daemon.

### 4.1.5 Frontend Architecture View

Frontend structure:
- Core shell: app layout, sidebar navigation, mode switching (`global`, `image`, `manual`, `sbom`).
- State and fetching:
  - React Query hooks for polling API and Prometheus endpoints.
  - Axios clients for backend and Prometheus.
  - AuthContext for login/logout/session token lifecycle.
- Feature components:
  - `CVETable` for vulnerability inspection/filtering/grouped views.
  - `ManualScanDashboard` for ad-hoc scan operations.
  - `SBOMDashboard` for component inventory search/export.
  - `TrendChart` and `ImageTrendChart` for time-series insight.

Design characteristics:
- Pull-based refresh model (query polling at fixed intervals).
- UI composition by dashboard mode; same data reused across cards, tables, and charts.
- Session-scoped authentication token storage in browser `sessionStorage`.

### 4.1.6 Data Flow Architecture

#### A. Automated Scan Cycle

```mermaid
sequenceDiagram
  participant Sch as Scheduler
  participant Api as API Server
  participant Dock as Docker Client
  participant Scn as Scanner
  participant Trv as Trivy Server/CLI
  participant St as Automated Store
  participant Met as Metrics Service

  Sch->>Api: RunScheduledScanCycle()
  Api->>Dock: ListScannableImageRefs()
  Dock-->>Api: image refs[]
  Api->>St: Retain(currentImages)
  loop each image
    Api->>Scn: ScanImage(image)
    Scn->>Trv: trivy image --format json
    Trv-->>Scn: vulnerability report
    Scn->>Trv: trivy image --format cyclonedx
    Trv-->>Scn: sbom document
    Scn-->>Api: ScanResult
    Api->>St: Set(result)
  end
  Api->>Met: Rebuild(store snapshot)
```

#### B. Manual Scan Flow

```mermaid
sequenceDiagram
  participant UI as Frontend
  participant Api as Backend API
  participant Scn as Scanner
  participant Trv as Trivy
  participant Mst as Manual Store

  UI->>Api: POST /api/manual-scans
  Api->>Scn: ScanImageWithOptions(image, creds, authUrl)
  Scn->>Trv: trivy image ...
  Trv-->>Scn: report
  Scn-->>Api: result
  Api->>Mst: SetActive(report as unsaved)
  Api-->>UI: ManualReport (Created)

  UI->>Api: POST /api/manual-scans/{id}/save
  Api->>Mst: Save(id)
  Mst-->>Api: persisted report
  Api-->>UI: saved report
```

#### C. Trend and Dashboard Query Flow

```mermaid
sequenceDiagram
  participant UI as Frontend
  participant Api as Backend
  participant Prom as Prometheus

  UI->>Api: GET /api/vulnerabilities/all
  Api-->>UI: scan snapshots

  Prom->>Api: scrape /metrics
  Api-->>Prom: trivy_* metrics

  UI->>Prom: /api/v1/query_range (...)
  Prom-->>UI: range vectors for charts
```

### 4.1.7 Security Architecture

Core controls:
- JWT-based API authorization (HS256, issuer/expiry validation).
- Credential verification with constant-time comparisons for login.
- Login rate limiter by source IP window and temporary block.
- CORS allowlist with explicit origin matching.
- Body size limits and strict JSON decoding (unknown field rejection).
- Manual-scan auth URL protection:
  - HTTPS required.
  - Allowlisted hosts only.
  - Local/private/loopback/link-local/multicast hosts blocked.

Security boundaries and assumptions:
- Backend trusts Docker daemon socket mount; host hardening is required.
- JWT secret and credentials are assumed secure in environment management.
- Prometheus scraping currently depends on provided auth values in config and must be aligned with backend auth credentials.

### 4.1.8 Scalability and Reliability Characteristics

Scalability model:
- Vertical scaling friendly for small/medium image fleets.
- Polling-based frontend and periodic scan model create predictable load.
- Trivy + registry latency dominate end-to-end scan duration.

Reliability features:
- Graceful HTTP shutdown.
- Scan-job timeouts for runaway protection.
- Thread-safe stores (`sync.RWMutex`).
- Manual-report durable persistence on save.

Known architecture limitations:
- Automated scan history is in-memory only (lost on backend restart).
- Single backend instance model; no shared state for horizontal backend scaling.
- No event bus; all updates are pull/poll based.

### 4.1.9 Architectural Decisions and Trade-offs

1. Trivy CLI invocation from backend container
- Benefit: simple integration, full command flexibility.
- Trade-off: process execution overhead and command-level error handling complexity.

2. In-memory automated store
- Benefit: fast read/write and low implementation complexity.
- Trade-off: non-persistent across restarts, limits historical analytics directly from backend.

3. Prometheus for trend persistence
- Benefit: efficient time-series storage and query for charts.
- Trade-off: operational dependency and scrape configuration maintenance.

4. Manual report explicit save model
- Benefit: prevents accidental dashboard pollution and keeps ad-hoc scans controlled.
- Trade-off: additional UX workflow for persistence decision.

## 4.2 DETAILED DESIGN

### 4.2.1 Module-Level Design (Backend)

#### A. API Layer

Main responsibilities:
- Route registration for auth, container/image inventory, scans, vulnerabilities, SBOM, health.
- Middleware stack:
  - Request logging and request ID propagation.
  - CORS check and preflight handling.
  - JWT auth guard except login/health/options.
  - Login endpoint rate limiter.

Input/output design principles:
- JSON only for API bodies.
- Strict schema decode (`DisallowUnknownFields`).
- Error responses normalized as `{ "error": "..." }`.

Key route contracts:
- `POST /api/auth/login` -> `{ accessToken, tokenType, expiresAt }`
- `GET /api/containers` -> `Container[]`
- `GET /api/images` -> `Image[]`
- `GET /api/vulnerabilities?image=...` -> `ScanResult`
- `GET /api/vulnerabilities/all` -> `ScanResult[]`
- `GET /api/manual-scans` -> `ManualState`
- `POST /api/manual-scans` -> `ManualReport`
- `POST /api/manual-scans/{id}/save` -> `ManualReport`
- `DELETE /api/manual-scans/{id}` -> `{ deleted: true }`
- `POST /api/manual-scans/cleanup-unsaved` -> `{ cleaned: bool }`
- `GET /api/sbom` -> paginated `{ rows, rowCount }`
- `GET /api/sbom/images` -> image summary list
- `GET /health` -> `{ status: "ok" }`

#### B. Scanner Layer

Pipeline steps:
1. Validate image reference format against allow-regex.
2. Validate optional auth URL against strict policy.
3. Execute Trivy vulnerability scan command (`json` output).
4. Parse and flatten vulnerabilities.
5. Enrich missing CVSS scores from NVD.
6. For automated scans, execute SBOM command (`cyclonedx` output).
7. Normalize SBOM components and link vulnerabilities.
8. Return normalized `ScanResult`.

Error taxonomy:
- Invalid input (`ErrInvalidImageName`, `ErrInvalidAuthURL`) -> client error.
- Upstream command failure (`ErrScanCommandFailed`) -> gateway-like failure.
- Parse failure (`ErrReportParseFailed`) -> internal processing error.

#### C. Parsing Layer

Vulnerability parser:
- Converts Trivy report object graph into flat vulnerability list.
- Applies fallback CVSS extraction from Trivy-provided CVSS maps if direct score absent.

SBOM parser:
- Parses CycloneDX document fields.
- Normalizes to consistent component shape.
- Infers package manager from PURL.
- Computes linked vulnerability IDs by package/component correlation.

#### D. Store Layer

Automated store (`Store`):
- Map keyed by image.
- Operations: `Set`, `Get`, `Snapshot`, `Retain`.
- Concurrency safety via RW mutex.

Manual report store (`ManualReportStore`):
- Maintains one active unsaved report and many saved reports.
- Persists saved reports to `manual-reports.json`.
- Uses deterministic sorting by latest scan time for display consistency.
- Writes with temp-file swap strategy to reduce corruption risk.

#### E. Metrics Layer

Metrics rebuild strategy:
- Resets all gauge vectors.
- Re-aggregates from current automated snapshot.

Published metric families:
- `trivy_vulnerabilities_total{image,severity,status}`
- `trivy_cve_count_by_severity{image,severity}`
- `trivy_cve_presence_by_severity{image,severity,cve_id}`
- `trivy_fixable_vulnerabilities_total{image,severity}`
- `trivy_will_not_fix_total{image}`
- `trivy_fix_deferred_total{image}`
- `trivy_last_scan_timestamp_seconds{image}`

#### F. Scheduler Layer

Design:
- Trigger immediate scan cycle at startup.
- Run periodic cycles with configured interval.
- Wrap each cycle with timeout context to cap execution duration.

### 4.2.2 Module-Level Design (Frontend)

#### A. Authentication Subsystem

Design details:
- Login form posts credentials to backend auth endpoint.
- Access token and expiry stored in `sessionStorage`.
- Axios request interceptor injects Bearer token.
- Response interceptor handles unauthorized responses and triggers logout.
- Auto-logout timer based on token expiry timestamp.

#### B. Data Access Subsystem

React Query usage:
- Polling intervals:
  - 30s for containers, vulnerabilities, and manual state.
  - 60s for trend queries.
- Query key design separates global trend, image trend, and SBOM pages.
- Mutation invalidates manual-scan query cache for immediate UI consistency.

#### C. Dashboard Composition

Global/Image dashboard:
- Severity cards aggregate vulnerability counts.
- Trend chart source is Prometheus query_range.
- CVE table supports:
  - text search,
  - severity filters,
  - status filters,
  - CVSS range filters,
  - pagination,
  - grouped-by-image expansion in global mode.

Manual dashboard:
- Form supports image + optional registry auth fields.
- Displays scan progress timer and completion state.
- Supports save/delete lifecycle per report.
- Distinguishes temporary unsaved state from persisted saved state.

SBOM dashboard:
- Server-side paginated table query.
- Debounced search input.
- CSV export fetches full current result set (bounded by query output).

### 4.2.3 Data Model Design

Core backend entities:
- `ScanResult`
  - `image`, `scannedAt`, `vulnerabilities[]`, `sbomFormat`, `sbomSpecVersion`, `sbomComponents[]`
- `DetectedVulnerability`
  - `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion`, `Status`, `Severity`, `Title`, `PrimaryURL`, `CVSSScore`
- `SBOMComponent`
  - `type`, `name`, `version`, `packageManager`, `license`, `purl`, `linkedVulnerabilities[]`
- `ManualReport`
  - `id`, `image`, `registry`, `scannedAt`, `vulnerabilities[]`, `saved`, `savedAt`
- `ManualState`
  - `activeReport`, `savedReports[]`

Storage strategy:
- Fast mutable operational data in memory.
- User-curated manual snapshots in JSON file persistence.
- Trend history delegated to Prometheus time-series database.

### 4.2.4 Interface and Protocol Design

Protocol:
- HTTP/1.1 JSON APIs for frontend-backend.
- Prometheus HTTP API for metrics queries.

Auth behavior:
- Bearer token for general API usage.
- Optional basic auth on `/metrics` for scrape compatibility.

CORS behavior:
- Explicit origin checks against configured allowlist.
- Methods allowed: GET, POST, DELETE, OPTIONS.

### 4.2.5 Validation and Error-Handling Design

Request validation:
- Content-Type enforced for JSON body endpoints.
- Request size capped on auth/manual scan endpoints.
- Manual scan image reference regex validation.
- Manual scan auth URL sanitization and allowlist policy.

Error mapping strategy:
- Validation errors -> 400 class.
- Not found for missing reports -> 404.
- Auth failures -> 401.
- Rate-limit block -> 429.
- Upstream scan failures -> 502.
- Timeout/cancel conditions mapped to request/gateway timeout semantics.

### 4.2.6 Concurrency and State Consistency

Backend concurrency:
- Shared maps guarded with `sync.RWMutex`.
- Scheduler and API handlers can execute concurrently without data races.
- Metrics rebuilt from snapshots to avoid partial state exposure.

Frontend consistency:
- Query cache invalidation after mutations ensures latest manual state.
- Polling + optimistic UI transitions balance responsiveness and correctness.

### 4.2.7 Observability and Diagnostics Design

Request diagnostics:
- Generated or forwarded `X-Request-ID` per request.
- Unified access log includes method/path/status/duration/bytes/client metadata.

Scan diagnostics:
- Manual and automated scan start/end/failure logs with timings.
- Trivy stderr captured and truncated in logs for debuggability.

Metrics diagnostics:
- Prometheus metrics reflect both count and uniqueness dimensions to support robust trend analysis.

### 4.2.8 Deployment and Configuration Design

Configuration management:
- Environment-variable first configuration with sensible defaults.
- Mandatory startup checks for auth credentials and JWT secret constraints.

Volume-backed data:
- `backend-data` for manual report persistence.
- `prometheus-data` for historical metrics.
- `trivy-cache` for scanner DB and cache.

Network topology:
- Services connected over shared Docker network.
- Host-exposed ports bound to loopback for local surface minimization.

### 4.2.9 Failure Scenarios and Recovery Design

Representative scenarios:
1. Trivy unavailable
- Automated/manual scans fail with upstream error.
- Existing stored results remain queryable.

2. NVD unavailable
- CVSS enrichment degrades gracefully.
- Core vulnerability ingestion still succeeds.

3. Backend restart
- Automated in-memory state cleared and rebuilt after next scan cycle.
- Saved manual reports remain available from disk.

4. Prometheus outage
- Charts fail to update, but API tables still function.
- Metric history continuity depends on Prometheus uptime and storage health.

### 4.2.10 Extension Design Paths

Near-term evolutions:
- Persist automated scan history in durable storage (PostgreSQL/Timescale).
- Add async job queue for manual scans to improve throughput control.
- Introduce RBAC with user store instead of single shared credential pair.
- Add webhook/event model for push updates to UI.
- Add policy engine for vulnerability gates (severity thresholds, CVSS policy).

Long-term architecture options:
- Multi-instance backend with shared persistent store.
- Service split between API gateway, scan workers, and report query service.
- Dedicated SBOM index/search service for very large component datasets.
