# Bug Tracker & Engineering Incident Log

This document tracks bugs encountered during development, root causes, fixes, and verification status.

| ID | Date | Phase | Component | Severity | Status | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BUG-001** | 2026-12-29 | Phase 2 | `backend/app/models/incident.py` | High | **Resolved** | `ImportError: cannot import name 'JSONType' from 'sqlalchemy.dialects.postgresql'` |
| **BUG-002** | 2026-12-29 | Phase 1/2 | `backend/app/core/telemetry.py` | Low | **Known / Non-fatal** | OTLP exporter logs `StatusCode.UNAVAILABLE` on shutdown when `otel-collector` is not running locally |
| **BUG-003** | 2026-12-29 | Phase 1 | `infra/docker-compose.yml` | Info | **Environment** | Docker Compose fails if Docker Desktop Linux Engine daemon is not started |
| **BUG-004** | 2026-12-29 | Phase 7 | `.github/workflows/ci-cd.yml` | Medium | **Resolved** | `Unable to resolve action aquasecurity/trivy-action@0.28.0` in GitHub Actions |

---

## Detailed Bug Reports

### BUG-001: SQLAlchemy `JSONType` ImportError in ORM Models
- **Detected**: During `pytest` collection in Phase 2 (`tests/test_phase1.py`, `tests/test_phase2_anomaly.py`).
- **Root Cause**: A bulk search-and-replace of `JSONB` -> `JSONType` accidentally replaced `from sqlalchemy.dialects.postgresql import JSONB` with `JSONType` and `JSON().with_variant(JSONType, "postgresql")`.
- **Fix**: Restored `from sqlalchemy.dialects.postgresql import JSONB` and defined `JSONType = JSON().with_variant(JSONB, "postgresql")`.
- **Verification**: Ran `pytest -v` — all 5 Phase 1 & Phase 2 tests passed.

### BUG-002: OTLP Span Exporter Connection Refused in Unit Tests
- **Detected**: At the end of `pytest` runs when `OTEL_EXPORTER_OTLP_ENDPOINT=localhost:4317` has no running OpenTelemetry Collector.
- **Root Cause**: `BatchSpanProcessor` attempts to flush spans to `localhost:4317` on process exit.
- **Impact**: Non-fatal warning printed to stderr; does not fail tests or API requests.
- **Mitigation**: In Docker Compose (`infra/docker-compose.yml`), `otel-collector:4317` is running; for unit tests, can be silenced by setting `OTEL_SDK_DISABLED=true` in test environments if desired.

### BUG-003: Docker Desktop Daemon Not Running
- **Detected**: Running `docker compose -f infra/docker-compose.yml up -d --build` when Docker Desktop is closed.
- **Error**: `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.`
- **Resolution**: Launch Docker Desktop and wait for the engine status to show Running before executing Compose or Kubernetes commands.

### BUG-004: `aquasecurity/trivy-action@0.28.0` Tag Not Found in GitHub Actions
- **Detected**: First GitHub Actions CI/CD run on commit `742f304` (`trivy-security-scan` job failed; `backend-test`, `frontend-build`, and `docker-build` passed).
- **Root Cause**: `aquasecurity/trivy-action` tags use a `v` prefix (e.g., `v0.36.0`), so `0.28.0` without `v` could not be resolved.
- **Fix**: Verified available tags via `git ls-remote --tags` and updated `.github/workflows/ci-cd.yml` to `aquasecurity/trivy-action@v0.36.0`.
