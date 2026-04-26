# Scope of Project

Project: DocSec (Container Security Dashboard)

## Project Boundaries

DocSec is scoped as a container security visibility platform for Docker-based environments. Its boundary includes discovery, scanning, enrichment, and dashboarding of container image risk data.

Inside the system boundary:
- Frontend dashboard (React + TypeScript) for viewing vulnerabilities, SBOM components, trends, and manual scans.
- Backend API (Go) for auth, orchestration, scan execution, normalization, and data serving.
- Trivy integration for vulnerability and CycloneDX SBOM generation.
- Prometheus integration for metrics collection and trend querying.
- Docker runtime integration for listing containers/images and deriving scannable image references.

Outside the system boundary:
- CI/CD pipeline orchestration and policy enforcement in external build systems.
- Automatic remediation or patching of vulnerable images.
- Cluster-level runtime protection (e.g., Kubernetes admission control, runtime IDS/IPS).
- Enterprise IAM/SSO providers (OIDC, SAML) and RBAC frameworks.
- Long-term vulnerability data warehouse and compliance workflow management.

## Included in Scope

- User authentication with JWT and protected API endpoints.
- Automated scheduled scans for discovered images.
- Manual scan workflow with optional registry credentials.
- Vulnerability listing per image and global aggregated views.
- SBOM component extraction, normalization, filtering, pagination, and export support.
- CVE enrichment from NVD for missing CVSS values.
- Security trend visualization using Prometheus time-series queries.
- Containerized deployment via Docker Compose.
- Basic operational observability via logs and metrics.

## Excluded from Scope

- Image signing/verification workflows (e.g., Sigstore/Cosign attestation validation).
- Build-time SBOM attestation pipelines and provenance frameworks.
- Automated ticketing, SLA workflows, and remediation approvals.
- Multi-tenant isolation and per-tenant data segregation.
- Distributed backend architecture with sharded/shared storage.
- Native support for orchestrators beyond Docker Compose as a first-class runtime control plane.
- Advanced compliance mapping (PCI, HIPAA, SOC 2 control evidence automation).

## Current Limitations

- Automated scan results are in-memory and not durable across backend restarts.
- Scan throughput is bounded by sequential scan execution and Trivy/registry responsiveness.
- NVD enrichment depends on external API availability and rate limits.
- Manual credential usage is request-scoped and relies on strict host allowlisting.
- Historical trend depth depends on Prometheus retention and storage sizing.
- Horizontal scaling of backend is limited by non-shared in-memory automated scan state.
- SBOM dependency detection quality depends on what package metadata exists in final runtime images.
- Scope is optimized for small-to-medium environments, not internet-scale multi-tenant operation.

## Assumptions

- Docker daemon access is available to the backend service.
- Environment secrets (JWT secret, auth credentials) are securely managed.
- Allowed frontend origins and scan-related host allowlists are correctly configured.
- Teams using DocSec handle remediation outside this system.
