# API Reference

Base URL (local): `http://localhost:8000`
Interactive OpenAPI Docs: `http://localhost:8000/docs`

## Health & Observability
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health/live` | Liveness probe |
| `GET` | `/health/ready` | Readiness probe (verifies PostgreSQL connectivity) |
| `GET` | `/metrics` | Prometheus metrics endpoint |

## Incidents
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/incidents` | List recent incidents (`?limit=50`) |
| `POST` | `/api/v1/incidents` | Manually create an incident |
| `GET` | `/api/v1/incidents/{incident_id}` | Get incident details by UUID |
| `POST` | `/api/v1/incidents/{incident_id}/correlate` | Correlate incident with recent deployments & K8s health |
| `POST` | `/api/v1/incidents/{incident_id}/analyze` | Run LangGraph AI Root Cause Analysis & propose remediations |
| `GET` | `/api/v1/incidents/{incident_id}/actions` | List proposed/executed remediation actions for an incident |

## Telemetry & Event Webhooks
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/webhooks/alertmanager` | Receive Prometheus Alertmanager alerts |
| `POST` | `/api/v1/webhooks/logs` | Ingest log batch -> Drain3 anomaly detection |
| `POST` | `/api/v1/webhooks/metrics` | Ingest metric point -> Z-score + IsolationForest |
| `POST` | `/api/v1/webhooks/deployments` | Record CI/CD deployment / GitHub Actions run |
| `POST` | `/api/v1/webhooks/security/trivy` | Ingest Trivy vulnerability scan report |

## Infrastructure & Service Context
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/context/service/{service_name}` | Unified K8s pod health, recent deployments & CVE summary |
