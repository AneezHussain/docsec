# TECHNICAL SPECIFICATION

Project: DocSec (Container Security Dashboard)
Date: 2026-04-19
Prepared from current source code and deployment files in this repository.

## 3.1 REQUIREMENTS

### 3.1.1 Functional

The system shall provide the following functional capabilities:

1. Authentication and Access Control
- The system shall authenticate users through `POST /api/auth/login` with username and password.
- The system shall issue JWT access tokens (HS256) with configurable TTL and issuer.
- The system shall protect all API routes except health and login with token-based authorization.
- The system shall support access to `/metrics` via either Basic Auth (same configured credentials) or Bearer token.
- The system shall enforce login rate limiting to reduce brute-force attempts.

2. Container and Image Discovery
- The system shall list Docker containers through `GET /api/containers`.
- The system shall list Docker images through `GET /api/images`.
- The system shall derive scannable image references from containers and skip unscannable digest-only refs.

3. Automated Vulnerability Scanning
- The system shall execute scheduled Trivy image scans for discovered images at configurable intervals.
- The system shall run an initial automated scan cycle on backend start.
- The system shall store automated scan results in memory, keyed by image.
- The system shall remove stale results when images are no longer present in the scan set.
- The system shall expose per-image vulnerability data through `GET /api/vulnerabilities?image=...`.
- The system shall expose all automated vulnerability results through `GET /api/vulnerabilities/all`.

4. Manual Scan Workflow
- The system shall accept user-triggered manual scan requests through `POST /api/manual-scans`.
- The system shall allow optional registry credentials (username/password) and optional auth URL (subject to validation and allowlist rules).
- The system shall keep a newly completed manual scan as an active unsaved report.
- The system shall persist selected manual reports through `POST /api/manual-scans/{id}/save`.
- The system shall delete manual reports through `DELETE /api/manual-scans/{id}`.
- The system shall clear unsaved active manual reports through `POST /api/manual-scans/cleanup-unsaved`.
- The system shall return current manual state (active + saved reports) via `GET /api/manual-scans`.

5. SBOM Generation and Querying
- The system shall generate CycloneDX SBOM data for automated scans.
- The system shall normalize SBOM components to a common structure (type, name, version, package manager, license, purl, linked vulnerabilities).
- The system shall expose searchable and paginated SBOM rows through `GET /api/sbom`.
- The system shall support SBOM filtering by image, search term, type, manager, and license.
- The system shall expose SBOM image summaries through `GET /api/sbom/images`.

6. CVE Enrichment
- The system shall enrich vulnerabilities with CVSS score from NVD if score is missing in Trivy output.
- The system shall cache NVD lookups in-memory for repeated CVE IDs.

7. Metrics and Trend Analytics
- The system shall publish Prometheus metrics for CVE totals, severity distribution, fixable counts, status counts, unique-CVE presence, and last scan timestamp.
- The frontend shall query Prometheus range APIs to render severity trend charts and image trend charts for selectable windows (`1m`, `10m`, `1h`, `24h`, `1mo`).

8. Frontend Dashboard Functions
- The system shall provide login UI and session-based token handling.
- The system shall provide a sidebar for switching among Global, Manual Scan, Image-specific, and SBOM dashboards.
- The system shall provide global and per-image CVE table views with search, severity/status/CVSS filtering, grouping, and pagination.
- The system shall provide severity cards for CRITICAL, HIGH, MEDIUM, LOW, FIXABLE, and NOFIX views.
- The system shall provide manual scan report list management (temporary vs saved states).
- The system shall provide SBOM table search, pagination, and CSV export.

### 3.1.2 Non-Functional

1. Security
- Credentials and secrets are externally configured via environment variables.
- JWT secret length is validated (`>= 32` characters).
- CORS policy is explicit allowlist-based; unknown origins are rejected.
- JSON request bodies are size-limited and unknown fields are rejected.
- Manual scan auth URL is HTTPS-only and allowlist-controlled; local/private hosts are blocked.
- Login endpoint has rate limiting and lockout window behavior.

2. Reliability and Availability
- Backend supports graceful shutdown with timeout-based HTTP server shutdown.
- Scheduled scan jobs run under bounded context timeouts.
- API provides health endpoint (`/health`).
- Manual saved reports are persisted to disk atomically (`.tmp` write + rename).

3. Performance and Scalability
- In-memory stores and maps enable low-latency query responses for current dataset sizes.
- Frontend polling intervals are tuned by data type (30s for API data, 60s for trend queries).
- SBOM endpoint enforces page size limits (max 200) to control payload size.
- NVD client uses caching to reduce repeated outbound lookups.

4. Observability and Operability
- HTTP request logging includes request ID, status, duration, bytes, remote, and user agent.
- Scan start/failure/completion logs are recorded for traceability.
- Prometheus metrics provide operational and security posture visibility.

5. Maintainability
- Clear backend package separation (`api`, `scanner`, `parser`, `store`, `scheduler`, `metrics`, `nvdclient`, `dockerclient`).
- Frontend uses typed models and React Query for predictable data-fetch patterns.
- Docker Compose enables consistent multi-service local and deployment setup.

6. Portability
- System is containerized and runs via Docker Compose.
- Frontend is static-built and served with Nginx.
- Backend is statically built Go binary on Alpine runtime image.

## 3.2 FEASIBILITY STUDY

### 3.2.1 Technical Feasibility

Assessment: **High**

Reasons:
- Existing implementation already covers the full core workflow: authentication, automated scans, manual scans, metrics, SBOM, and dashboard analytics.
- Technology stack is mature and widely supported: Go, React/TypeScript, Trivy, Prometheus, Docker Compose.
- Integration points are clear and already implemented:
  - Docker API integration for runtime discovery.
  - Trivy server + CLI execution for scanning and SBOM.
  - NVD API enrichment with cache.
  - Prometheus metrics pipeline for trends.
- Security controls are implemented in core request paths (auth middleware, CORS allowlist, body limits, auth URL validation).

Technical risks and constraints:
- Automated scan results are in-memory; backend restart clears automated history.
- Scan throughput depends on Trivy server responsiveness and external registry/network conditions.
- NVD enrichment depends on external API availability and rate limits.
- Hardcoded Prometheus basic auth in current config should be aligned with environment-based credential strategy.

Conclusion:
- The project is technically feasible for academic, internal, and small-to-medium operational use.
- For enterprise scaling, persistence and horizontal scaling design would need enhancement.

### 3.2.2 Economic Feasibility

Assessment: **Moderate to High (cost-effective for target scope)**

Cost drivers:
- Infrastructure runtime costs for containers (frontend, backend, trivy, prometheus).
- Compute and storage usage depending on image count and scan frequency.
- Operational maintenance (patching, upgrades, monitoring, backup).
- Potential API usage limits for external CVE enrichment services.

Cost-saving factors:
- Open-source core stack (Go, React, Trivy, Prometheus, Docker, Nginx).
- No mandatory commercial scanner licensing in current architecture.
- Containerized deployment reduces environment setup and support overhead.
- Automated scanning and dashboarding reduce manual security triage effort.

Conclusion:
- Economically feasible for organizations requiring continuous container vulnerability monitoring without high licensing spend.
- ROI increases when replacing manual scan/report workflows and improving vulnerability response visibility.

### 3.2.2 Social Feasibility

Assessment: **High**

User and organizational acceptance factors:
- Security teams benefit from centralized vulnerability visibility and trend insights.
- DevOps teams gain immediate per-image risk view and runtime status context.
- Manual scan dashboard supports ad-hoc validation without contaminating automated trend baselines.
- SBOM visibility supports compliance, audit readiness, and software supply-chain transparency.

Operational adoption considerations:
- Requires user familiarity with container image naming and registry auth context.
- Requires secure credential handling practices for `.env` and infrastructure secrets.
- Requires ownership for scan policy and remediation workflows (outside tool scope).

Conclusion:
- Strong social feasibility where container security accountability already exists and teams need practical, shared visibility.

## 3.3 SYSTEM SPECIFICATION

### 3.3.1 Hardware Specification

The software is containerized; hardware depends on deployment scale. The following practical baseline is recommended.

1. Development / Pilot Environment (minimum)
- CPU: 4 vCPU
- RAM: 8 GB
- Storage: 20-40 GB SSD
- Network: stable internet access for container registries and NVD API

2. Small Production Environment (recommended)
- CPU: 8 vCPU
- RAM: 16 GB
- Storage: 80+ GB SSD (for Prometheus retention + Trivy cache + logs)
- Network: low-latency outbound access to registries and NVD

3. Host-Level Requirements
- Docker Engine / Docker Desktop with Compose v2 support
- Access to Docker socket for backend container (`/var/run/docker.sock` mounted read-only)
- Persistent volumes for:
  - Trivy cache
  - Prometheus TSDB
  - Backend manual report data

4. Sizing Notes
- Higher scan frequency and larger image sets increase CPU/network demand.
- Prometheus retention (`90d` in current compose command) drives storage growth.
- SBOM generation and large vulnerability sets increase backend memory usage.

### 3.3.2 Software Specification

1. Core Stack
- Backend: Go (`go 1.25`), HTTP API + scheduler + metrics
- Frontend: React `19`, TypeScript `5.9`, Vite `8`
- Scanner: Trivy server mode + Trivy CLI in backend runtime image
- Metrics: Prometheus
- Web serving: Nginx (frontend runtime)
- Orchestration: Docker Compose

2. Backend Dependencies (major)
- `github.com/docker/docker` for container/image discovery
- `github.com/golang-jwt/jwt/v5` for JWT auth
- `github.com/prometheus/client_golang` for metrics instrumentation

3. Frontend Dependencies (major)
- `@tanstack/react-query` for API state/query management
- `@tanstack/react-table` for CVE/SBOM table rendering
- `axios` for HTTP client
- `recharts` for trend visualizations
- `lucide-react` for UI iconography

4. Container Images in Deployment
- Trivy: `ghcr.io/aquasecurity/trivy:latest`
- Backend runtime base: `alpine:3.20` (built from Go `1.25-alpine` stage)
- Frontend build base: `node:20-alpine`
- Frontend runtime: `nginx:1.27-alpine`
- Prometheus: `prom/prometheus:latest`

5. Configuration Surface (environment-driven)
- Service and scan settings: `BACKEND_ADDR`, `TRIVY_SERVER`, `SCAN_INTERVAL`, `MANUAL_REPORTS_DIR`, `DOCKER_HOST`
- Auth settings: `AUTH_USERNAME`, `AUTH_PASSWORD`, `AUTH_JWT_SECRET`, `AUTH_TOKEN_TTL`, `AUTH_JWT_ISSUER`
- Security settings: `CORS_ALLOWED_ORIGINS`, `TRIVY_ALLOWED_AUTH_HOSTS`
- CVE enrichment: `NVD_API_URL`, `NVD_API_KEY`
- Frontend build behavior: `VITE_DEFAULT_TREND_WINDOW`

6. Interfaces and Protocols
- RESTful JSON APIs between frontend and backend.
- Prometheus HTTP API (`/api/v1/query_range`) for trends.
- Docker API via mounted host socket.
- Outbound HTTPS to registries/NVD.

7. Data Persistence
- Automated scan store: in-memory map (non-persistent across restart).
- Manual saved reports: JSON file persisted to backend data volume.
- Prometheus metrics history: persisted in Prometheus data volume.
- Trivy vulnerability DB/cache: persisted in Trivy cache volume.

8. Compatibility Notes
- Designed primarily for Linux-container runtime under Docker.
- Frontend accessible by modern browsers supporting ES modules.
- CORS configuration must include deployed frontend origin.
