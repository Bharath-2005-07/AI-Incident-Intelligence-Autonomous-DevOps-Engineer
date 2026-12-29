# AI Incident Intelligence & Autonomous DevOps Engineer

An AI-powered **SRE & DevSecOps Copilot** that ingests application logs, metrics, traces, Kubernetes health, and CI/CD deployment events—detects anomalies using machine learning, performs multi-step **Root Cause Analysis (RCA)** via **LangGraph**, proposes remediations behind a **Human-in-the-Loop (HITL)** approval gate, and generates blameless post-incident reports.

---

## Architecture

```mermaid
flowchart LR
    APP["Target Microservices\n(FastAPI + OpenTelemetry)"] --> OTEL["OpenTelemetry Collector"]
    OTEL --> PROM["Prometheus & Alertmanager"]
    PROM --> GRAF["Grafana Dashboards"]
    PROM -->|Webhooks| API["FastAPI Backend"]
    GHA["GitHub Actions\n(Deploys & CI)"] -->|Webhooks| API
    TRIVY["Trivy Security Scans"] -->|Webhooks| API
    K8S["Kubernetes Cluster"] <-->|Health & Rollback| API

    API --> ML["ML Anomaly Engine\n(Drain3 + IsolationForest)"]
    ML --> PG[("PostgreSQL 16")]
    API --> LG["LangGraph RCA Agent\n(Gemini / Ollama)"]
    LG --> HITL["HITL Approval Gate"]
    HITL -->|Approved| K8S
```

---

## Tech Stack

- **Backend**: Python 3.12, FastAPI, Pydantic v2, Async SQLAlchemy, Alembic
- **AI & ML**: LangGraph (Gemini / Ollama), `Drain3` (log template mining), `scikit-learn` (`IsolationForest` + Z-score)
- **Observability**: OpenTelemetry Collector, Prometheus, Alertmanager, Grafana
- **Infrastructure & DevSecOps**: Docker, Docker Compose, Kubernetes (`kubernetes` client), GitHub Actions, Trivy
- **Database**: PostgreSQL 16

---

## Implementation Progress

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 1** | Foundation, PostgreSQL Schema, Target App & Observability Sandbox | Completed |
| **Phase 2** | Telemetry Ingestion & ML Anomaly Detection (`Drain3` + `IsolationForest`) | Completed |
| **Phase 3** | CI/CD Deployment Correlation, K8s Health Monitor, Trivy & OWASP/CSRF Threat RAG | Completed |
| **Phase 4** | LangGraph AI Root Cause Analysis (RCA) & Remediation Planner | Completed |
| **Phase 5** | Human-in-the-Loop (HITL) Execution & Postmortem Report Generator | Completed |
| **Phase 6** | React + Vite + Tailwind Incident Command Dashboard | Completed |
| **Phase 7** | Kubernetes Production Manifests, RBAC & CI/CD Pipeline | Completed |

---

## Quick Start (Local Docker Compose)

```powershell
# 1. Configure environment
cp .env.example .env

# 2. Start PostgreSQL, OTel Collector, Prometheus, Alertmanager, Grafana, target-app & backend
docker compose -f infra/docker-compose.yml up -d --build
```

- **Backend Swagger Docs**: http://localhost:8000/docs
- **Target Orders Service**: http://localhost:8001/orders
- **Prometheus**: http://localhost:9090
- **Grafana**: http://localhost:3000 (`admin` / `admin`)

### Running Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Documentation

- [Executive & Engineering Deep-Dive (Architecture & Design Rationale)](docs/EXECUTIVE_ENGINEERING_DEEPDIVE.md)
- [End-to-End Working & Deployment Guide](docs/END_TO_END_GUIDE.md)
- [Real-Environment Testing & Project Integration Guide](docs/TESTING_AND_INTEGRATION_GUIDE.md)
- [System Architecture & ER Diagrams](docs/ARCHITECTURE.md)
- [API Reference](docs/API_REFERENCE.md)
- [Operations & Developer Runbook](docs/RUNBOOK.md)
- [Bug Tracker & Engineering Log](docs/BUG_TRACKER.md)
