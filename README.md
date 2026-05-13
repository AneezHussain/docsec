# Docsec - Container Security and Vulnerabilitiy Management Platform

DocSec is a container security dashboard built around Trivy.
It provides:
- automated image vulnerability scanning
- manual image scanning
- SBOM browsing
- CVE trend charts
- CVSS enrichment from NVD

## Tech Stack

- Frontend: React + TypeScript + Vite
- Backend: Go
- Scanner: Trivy server mode
- Metrics: Prometheus
- Runtime: Docker Compose

## Screenshots

![Global Dashboard (Total CVE Count)](assets/17ZhNjQWC0sEgGFsHx0AoGAAd3CcN5bWfrrWQo3IJ_s=.png)

![Global Dashboard (Per Image CVE Count)](assets/VXjPOTpKEPWFYqZBCCwpYDUeQZVOwYqN71yxHSlQaZ4=.png)

![Manual Scan](assets/klzSTnmlXFKEXCB7QIG3ov6d15wsWUehM966qiRofYE=.png)

![Results with Filter options and CSV Export](assets/1zSYdtNOjY2pa5eP83n1DbJL9pofTUCE-qj5bLmGzag=.png)

![Environment SBOM Directory](assets/0-XGkkAbTy0YlDTanPMJbAzGq7B7f7U817IOtP6jueY=.png)

## Prerequisites

- Docker Desktop (or Docker Engine + Docker Compose v2)
- Git

## Project Structure

- `frontend/`: UI application
- `backend/`: API, scan orchestration, auth, SBOM/CVE processing
- `docker-compose.yml`: multi-service setup
- `.env`: runtime/build configuration for the stack

## Environment Configuration

Create or edit the root `.env` file.

Current variables:

```env
# Backend service
BACKEND_ADDR=:8081
TRIVY_SERVER=http://trivy:8088
MANUAL_REPORTS_DIR=/data/manual-reports
SCAN_INTERVAL=30s
DOCKER_HOST=unix:///var/run/docker.sock

# Auth / JWT
AUTH_USERNAME=change-me
AUTH_PASSWORD=change-me
AUTH_JWT_SECRET=replace-with-a-random-32-char-min-secret
AUTH_TOKEN_TTL=1h
AUTH_JWT_ISSUER=trivy-uo

# Security controls
CORS_ALLOWED_ORIGINS=http://localhost:3033
# Empty disables user-supplied authUrl for manual scans.
TRIVY_ALLOWED_AUTH_HOSTS=

# NVD enrichment (optional API key)
NVD_API_URL=https://services.nvd.nist.gov/rest/json/cves/2.0
NVD_API_KEY=

# Frontend chart default window: one of 1m, 10m, 1h, 24h, 1mo
VITE_DEFAULT_TREND_WINDOW=1mo
```

Notes:
- `AUTH_USERNAME`, `AUTH_PASSWORD`, and `AUTH_JWT_SECRET` are required at startup.
- `AUTH_JWT_SECRET` must be at least 32 characters.
- `NVD_API_KEY` is optional but recommended for higher NVD API throughput.
- `VITE_DEFAULT_TREND_WINDOW` is used at frontend build time. Rebuild frontend after changing it.
- `CORS_ALLOWED_ORIGINS` should only include trusted frontend origins.
- Keep `TRIVY_ALLOWED_AUTH_HOSTS` empty unless you explicitly need registry auth URLs for manual scans.

## Installation and Run (Docker)

1. Clone the repository and move into it.

```bash
git clone <your-repo-url>
cd docsec
```

2. Ensure the external Docker network exists (required by `docker-compose.yml`).

```bash
docker network create pangolin
```

3. Review/update `.env` in the project root.

4. Build and start all services.

```bash
docker compose up -d --build
```

5. Verify service configuration.

```bash
docker compose config
```

## Access

- Frontend: `http://localhost:3033`
- Backend API: `http://localhost:8081`
- Trivy server: `http://localhost:8088`
- Prometheus: `http://localhost:9099`

Login:
- username: value of `AUTH_USERNAME`
- password: value of `AUTH_PASSWORD`

## Common Commands

```bash
# Stop services
docker compose down

# Stop services and remove volumes
docker compose down -v

# View logs
docker compose logs -f

# Rebuild only frontend (needed after VITE_DEFAULT_TREND_WINDOW change)
docker compose up -d --build frontend
```

## Development (Frontend only)

```bash
npm install
npm run dev
```

This runs the frontend dev server from the root package scripts.
