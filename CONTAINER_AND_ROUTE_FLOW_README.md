# Container and API Flow README

This document explains:
- Why the project runs **4 containers**.
- What the so-called "backend nginx container" actually is.
- How backend Go API is configured and reached.
- How many API routes exist.
- Detailed flow for each route.
- What reverse proxy does in this stack.

## 1. Why 4 Containers?

The stack is intentionally split into 4 services in `docker-compose.yml`:

1. `frontend` container (Nginx + static React build)
- Serves the frontend files (`index.html`, JS, CSS).
- Works as reverse proxy for `/api/*` and `/prometheus/*`.
- Exposed to host on `127.0.0.1:3033`.

2. `backend` container (Go API server)
- Runs the Go binary (`/app/backend`).
- Exposes REST API and `/health`.
- Exposes `/metrics` (auth protected).
- Talks to Docker socket, Trivy, NVD, local stores.
- Exposed to host on `127.0.0.1:8081`.

3. `trivy` container (scanner service)
- Runs Trivy in server mode on port `8088`.
- Backend invokes Trivy scans against this service.
- Has persistent cache volume (`trivy-cache`).

4. `prometheus` container (metrics/time-series)
- Scrapes backend `/metrics` every configured interval.
- Stores time-series history for trend charts.
- Exposed to host on `127.0.0.1:9099`.

## 2. Clarification: "Backend Nginx Container"

There is **no separate backend nginx container**.

Important distinction:
- Nginx exists only inside the `frontend` container.
- The `backend` container is pure Go API server (no Nginx process).

So when you call from browser:
- Browser -> `frontend` Nginx (`:3033`) -> proxies `/api/*` to backend (`backend:8081`)

## 3. Backend Go API Configuration Flow

Backend configuration comes from environment variables in compose:
- `BACKEND_ADDR` (default `:8081`)
- `TRIVY_SERVER` (default `http://trivy:8088`)
- `MANUAL_REPORTS_DIR` (default `/data/manual-reports`)
- `SCAN_INTERVAL`
- `DOCKER_HOST`
- auth settings (`AUTH_USERNAME`, `AUTH_PASSWORD`, `AUTH_JWT_SECRET`, TTL, issuer)
- NVD settings (`NVD_API_URL`, `NVD_API_KEY`)
- CORS and manual auth host allowlist settings

Backend startup flow:
1. Read env vars.
2. Validate required auth values and JWT secret length.
3. Initialize docker client, stores, metrics service, scanner service, NVD client.
4. Build API server and middleware chain.
5. Start scheduler for automated scans.
6. Listen on configured address (`:8081`).

## 4. What Reverse Proxy Does Here

The `frontend/nginx.conf` reverse proxy responsibilities:

1. SPA/static hosting
- `location /` serves frontend assets and falls back to `index.html` for client-side routing.

2. API forwarding
- `location /api/` forwards requests to `http://backend:8081`.
- Adds forwarding headers:
  - `X-Real-IP`
  - `X-Forwarded-For`
  - `X-Request-ID`
- Uses long read/send timeouts for backend operations.

3. Manual scan special timeout
- `location ^~ /api/manual-scans` has very long timeout (`1d`) to avoid cutting long-running manual scans.

4. Prometheus forwarding
- `location /prometheus/` rewrites path and proxies to `http://prometheus:9090`.
- Frontend queries Prometheus through this path, avoiding browser CORS complexity.

In short: reverse proxy is the traffic router between browser and internal services.

## 4.1 How Proxying Works for a Normal Browser Request

The important idea is that the browser usually talks only to the `frontend` container first.
The browser does not need to know where the backend lives internally.

### Example: a request to `/api/containers`

1. The user opens the SPA in the browser at `http://localhost:3033`.
2. The React app calls the backend using a relative URL such as `/api/containers`.
3. Because the request goes to the same origin as the SPA, the browser sends it to the `frontend` container on port `3033`.
4. Nginx inside the `frontend` container sees that the path starts with `/api/`.
5. The Nginx `location /api/` block forwards the request to `http://backend:8081` inside the Docker network.
6. Nginx adds forwarding headers such as `X-Real-IP`, `X-Forwarded-For`, and `X-Request-ID`.
7. The backend Go server receives the request on port `8081` and runs its middleware chain:
  - request logging
  - CORS check
  - authentication check
8. The actual handler runs, returns JSON, and sends it back to Nginx.
9. Nginx passes that response back to the browser.

So the flow is:

`Browser -> frontend Nginx -> backend Go API -> frontend Nginx -> Browser`

### Example: a request to `/prometheus/api/v1/query_range`

1. The browser asks the frontend for a Prometheus chart.
2. The frontend uses the `/prometheus/` path.
3. Nginx rewrites `/prometheus/api/v1/query_range` to `/api/v1/query_range`.
4. Nginx forwards the request to `http://prometheus:9090`.
5. Prometheus answers with time-series data.
6. Nginx returns the data to the browser.

This is why the frontend can show charts without the browser directly contacting the Prometheus container.

### Example: a request to `/metrics`

`/metrics` is different.

- It is served by the backend Go server.
- It is **not** proxied through the frontend Nginx container.
- Prometheus scrapes it directly from the backend container.

So the path is:

`Prometheus -> backend Go server (/metrics)`

and not:

`Browser -> frontend Nginx -> /metrics`

## 4.2 Why the Frontend Uses a Reverse Proxy Instead of Direct Calls

The reverse proxy avoids several problems:

- The browser only needs one public origin: `localhost:3033`.
- No extra browser CORS setup is needed for normal API calls.
- Internal container names like `backend` and `prometheus` stay hidden from the browser.
- Long-running scan requests can be given longer timeouts at the proxy layer.
- Static assets, app routes, API routes, and Prometheus chart routes all stay under one entry point.

That means the frontend acts like the public gateway, while the backend and Prometheus remain internal services.

## 5. How Many API-Based Routes Are There?

### Route patterns registered under `/api`
There are **10 API route patterns**:

1. `/api/auth/login`
2. `/api/containers`
3. `/api/images`
4. `/api/manual-scans/cleanup-unsaved`
5. `/api/manual-scans/`
6. `/api/manual-scans`
7. `/api/sbom`
8. `/api/sbom/images`
9. `/api/vulnerabilities`
10. `/api/vulnerabilities/all`

### Actual API operations (method + route)
There are **12 API operations** currently used:

1. `POST /api/auth/login`
2. `GET /api/containers`
3. `GET /api/images`
4. `GET /api/manual-scans`
5. `POST /api/manual-scans`
6. `POST /api/manual-scans/cleanup-unsaved`
7. `POST /api/manual-scans/{id}/save`
8. `DELETE /api/manual-scans/{id}`
9. `GET /api/sbom`
10. `GET /api/sbom/images`
11. `GET /api/vulnerabilities?image=...`
12. `GET /api/vulnerabilities/all`

Additional non-API endpoints:
- `GET /health`
- `GET /metrics` (protected)

## 6. Request Flow Before Any Route Handler

For protected API routes, request passes middleware in this order:

1. Nginx reverse proxy forwards request to backend.
2. Backend request logging middleware:
- creates/propagates request ID
- adds `X-Request-ID` to response
- logs method/path/status/duration
3. CORS middleware:
- validates origin against allowlist
- handles OPTIONS preflight
4. API auth middleware:
- skips `/health` and `/api/auth/login`
- validates bearer token for all other API routes
5. Route handler executes.

`/api/auth/login` also passes login rate limiter middleware.

## 7. Detailed Flow for Each Route

## 7.1 `POST /api/auth/login`
Purpose: User login to receive JWT.

Flow:
1. Request goes through Nginx `/api/` proxy to backend.
2. Login rate limiter checks attempts by client IP.
3. Backend validates JSON body and credentials.
4. If valid, backend signs JWT with configured secret.
5. Returns `{ accessToken, tokenType, expiresAt }`.

## 7.2 `GET /api/containers`
Purpose: List Docker containers for sidebar.

Flow:
1. Frontend sends request with bearer token.
2. Backend auth middleware validates token.
3. Handler calls docker client `ListContainers`.
4. Returns normalized container list (`id`, `name`, `image`, `status`, `running`).

## 7.3 `GET /api/images`
Purpose: List Docker images.

Flow:
1. Auth check.
2. Handler calls docker client `ListImages`.
3. Returns image records (`id`, tags, size).

## 7.4 `GET /api/manual-scans`
Purpose: Fetch manual scan state.

Flow:
1. Auth check.
2. Handler reads `ManualReportStore.State()`.
3. Returns:
- optional `activeReport` (unsaved)
- `savedReports[]` (persisted)

## 7.5 `POST /api/manual-scans`
Purpose: Run ad-hoc manual scan (does not alter automated trend store).

Flow:
1. Auth check.
2. Validate JSON body (`image`, optional `username/password/authUrl`).
3. Create request-scoped timeout context (10 min).
4. Call scanner `ScanImageWithOptions`:
- validate image/authUrl
- run Trivy CLI via Trivy server
- parse vulnerabilities
- enrich missing CVSS with NVD
5. Build manual report (`saved=false`) and set as active report.
6. Return `201 Created` with report.

## 7.6 `POST /api/manual-scans/cleanup-unsaved`
Purpose: Clear temporary active manual report.

Flow:
1. Auth check.
2. Handler calls `ManualReportStore.CleanupUnsaved()`.
3. Returns `{ cleaned: true|false }`.

## 7.7 `POST /api/manual-scans/{id}/save`
Purpose: Persist selected active manual report.

Flow:
1. Auth check.
2. Parse `{id}` from path.
3. Store saves report:
- mark `saved=true`
- set `savedAt`
- write to disk (`manual-reports.json`) via temp-file rename
4. Returns saved report.

## 7.8 `DELETE /api/manual-scans/{id}`
Purpose: Delete manual report (active or saved).

Flow:
1. Auth check.
2. Parse `{id}` from path.
3. If active report ID matches -> remove from memory.
4. Else remove from saved map and persist disk file.
5. Return `{ deleted: true }`.

## 7.9 `GET /api/sbom`
Purpose: Paginated searchable SBOM rows from automated scans.

Flow:
1. Auth check.
2. Parse query filters (`image`, `search`, `type`, `manager`, `license`, `sort`, `page`, `pageSize`).
3. Build grouped rows from in-memory automated store snapshot.
4. Apply filter/sort/pagination.
5. Return `{ rows, rowCount }`.

## 7.10 `GET /api/sbom/images`
Purpose: SBOM summary by image.

Flow:
1. Auth check.
2. Read store snapshot.
3. Build summary per image (`image`, `scannedAt`, `componentCount`).
4. Sort by most recent scan time.
5. Return summary list.

## 7.11 `GET /api/vulnerabilities?image=...`
Purpose: Vulnerabilities for one image.

Flow:
1. Auth check.
2. Validate `image` query parameter.
3. Look up image in automated store map.
4. Return scan result or 404 if absent.

## 7.12 `GET /api/vulnerabilities/all`
Purpose: All automated scan results.

Flow:
1. Auth check.
2. Read snapshot of full automated store.
3. Return array of per-image `ScanResult` objects.

## 8. Automated Background Flow (Not a direct route)

Scheduler flow:
1. At startup and each interval, backend calls `RunScheduledScanCycle`.
2. Read scannable image refs from Docker containers.
3. Remove stale images from automated store.
4. Scan each image through Trivy.
5. Persist result in automated store.
6. Rebuild Prometheus metric gauges.

This is why dashboards update even without manual scans.

## 9. End-to-End Browser Flow Example

Example for dashboard load:
1. User opens `http://localhost:3033` -> frontend Nginx serves SPA.
2. User logs in -> frontend calls `POST /api/auth/login` via Nginx proxy.
3. Frontend stores JWT in session storage.
4. Frontend polls:
- `/api/containers`
- `/api/vulnerabilities/all`
- `/api/manual-scans`
5. Frontend chart queries go to `/prometheus/api/v1/query_range` (proxied by Nginx to Prometheus).

## 10. Quick Answers to Your Exact Questions

1. Why four containers?
- Separation of concerns: UI+proxy, API/orchestration, scanning engine, metrics store/query.

2. What does backend nginx container do?
- There is no backend nginx container. Nginx is in frontend container and acts as static server + reverse proxy.

3. Backend Go API configured where?
- In backend container via environment variables in compose and `.env`.

4. How many API routes?
- 10 route patterns under `/api`, 12 concrete API operations.

5. What reverse proxy does?
- Routes `/api/*` to backend, `/prometheus/*` to Prometheus, serves SPA files, injects forwarding headers, and applies route-specific timeouts.
