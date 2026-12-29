# Executive & Engineering Deep-Dive: AI Incident Intelligence & Autonomous DevOps Engineer

> **Audience**: Engineering Managers (5+ yrs), Staff SREs, and DevSecOps Architects  
> **Goal**: Explain *how* all 8 services integrate end-to-end and *why* each architectural and technology decision was made.

---

## 1. The Problem & Engineering Thesis

In modern microservice architectures, **Mean Time to Resolution (MTTR)** is dominated not by fixing code, but by **context switching** across 5+ disconnected tools during an outage:
1. Checking **Grafana/Prometheus** for metric spikes
2. Grepping **logs** for unseen exceptions
3. Checking **GitHub Actions** to see who deployed recently
4. Running `kubectl describe pod` for **OOMKills / CrashLoopBackOff**
5. Checking **Trivy / security advisories** for CVEs or active attacks

**Our Solution** unifies telemetry ingestion, unsupervised ML anomaly detection, CI/CD + Kubernetes + Security correlation, **LangGraph** multi-step Root Cause Analysis (RCA), and **Human-in-the-Loop (HITL)** remediation into a single control plane.

---

## 2. System Integration Architecture

```mermaid
flowchart LR
    subgraph Workloads["Monitored Workloads"]
        APP["orders-service\n(FastAPI + OTel SDK)"]
        K8S["Kubernetes API\n(Pods, Events, Deployments)"]
        GHA["GitHub Actions\n(CI/CD & Trivy)"]
    end

    subgraph Observability["Telemetry & Alerting Plane"]
        OTEL["OpenTelemetry Collector\n(:4317 gRPC / :4318 HTTP)"]
        PROM["Prometheus\n(:9090 Scrape + Rules)"]
        AM["Alertmanager\n(:9093 Dedup + Webhook)"]
        GRAF["Grafana\n(:3000 Dashboards)"]
    end

    subgraph ControlPlane["AI Incident Intelligence Backend (:8000)"]
        ING["Webhook & Ingestion API"]
        ML["ML Anomaly Engine\n(Drain3 + IsolationForest)"]
        CORR["CI/CD + K8s + Security RAG"]
        LG["LangGraph RCA Agent\n(Gemini / Ollama / Fallback)"]
        HITL["HITL Approval Gate\n& Remediation Executor"]
        RPT["Postmortem Generator"]
    end

    subgraph DataUI["Persistence & Presentation"]
        PG[("PostgreSQL 16\n(:5432)")]
        UI["React + Vite + Nginx\n(:5173)"]
    end

    APP -->|OTLP Traces/Metrics| OTEL
    OTEL -->|Prometheus Exporter :8889| PROM
    APP -->|/metrics| PROM
    PROM --> GRAF
    PROM -->|Firing Alerts| AM
    AM -->|POST /webhooks/alertmanager| ING
    GHA -->|POST /webhooks/deployments & /trivy| ING
    K8S <-->|k8s Python Client| CORR

    ING --> ML --> PG
    CORR --> PG
    PG <--> LG --> HITL
    HITL -->|Approved Only| K8S
    LG --> RPT --> PG
    UI <-->|/api/v1/*| ControlPlane
```

---

## 3. Component-by-Component Integration & "Why We Chose It"

### A. Observability Plane (`target-app`, `otel-collector`, `prometheus`, `alertmanager`, `grafana`)
- **How they integrate**:
  - `orders-service` exposes `/metrics` (via `prometheus-fastapi-instrumentator`) and pushes distributed traces to `otel-collector:4317`.
  - **Prometheus** scrapes `orders-service` and `backend` every 10s, evaluates 3 SLO rules (`HighHttpErrorRate`, `HighRequestLatency`, `TargetServiceDown`), and feeds **Grafana** (`localhost:3000`) with pre-provisioned dashboards.
  - When a rule breaches for its `for:` window (e.g., 20s–30s), **Alertmanager** deduplicates and groups the alert, then POSTs JSON to `http://backend:8000/api/v1/webhooks/alertmanager`.
- **Why this design**:
  - **Vendor-neutral OpenTelemetry**: Any microservice (Node, Go, Java, Python) can plug in without changing the backend.
  - **Alertmanager `for:` + grouping**: Prevents alert storms from creating 100 duplicate incidents for one outage.

### B. ML Anomaly Engine (`backend/app/services/anomaly/`)
- **How it integrates**:
  - Raw logs hit `POST /api/v1/webhooks/logs`; metrics hit `POST /api/v1/webhooks/metrics`.
  - `Drain3` mines log templates in real time (`<*>` wildcards for IDs/timestamps) and flags unseen or critical templates.
  - `IsolationForest` + rolling Z-score evaluates `[latency_p95_ms, error_rate, cpu_pct, memory_pct]` against per-service sliding windows.
  - `IncidentClassifier` maps anomalies to `P1`–`P4` severity and category (`application`, `infrastructure`, `deployment`, `security`, `network`).
- **Why ML before LLMs**:
  - Calling an LLM on every log line is **too slow and expensive**. Running lightweight unsupervised ML (`Drain3` + `IsolationForest`) filters 99.9% of normal noise in milliseconds and only wakes the AI agent when a real anomaly occurs.

### C. Context Correlator & Kubernetes Monitor (`backend/app/services/cicd/`, `k8s/`)
- **How it integrates**:
  - `DeploymentCorrelator` matches incident timestamps against recent `DeploymentRecord`s (60-minute lookback), scoring time proximity, failed CI status, and high-risk file diffs (`config.py`, `Dockerfile`, `migrations`, `k8s/`).
  - `KubernetesMonitor` queries the K8s API (`CoreV1Api`, `AppsV1Api`) for `CrashLoopBackOff`, `OOMKilled`, pod restarts, and warning events—with a seamless simulated fallback when running locally on Docker Compose without a cluster.
- **Why**: Most production outages are caused by **recent changes**. Correlating commits + pod states gives the AI agent factual grounding instead of generic guesses.

### D. Project-Aware Security Threat RAG (`backend/app/services/security/`)
- **How it integrates**:
  - `POST /api/v1/webhooks/security/trivy` ingests Trivy JSON CVE reports (`CRITICAL`/`HIGH`).
  - `POST /api/v1/security/threat-check` uses **TF-IDF + cosine-similarity RAG** over OWASP Top 10, CSRF, Supply-Chain, and optional live **CISA KEV** feeds—filtering strictly by the target project's `tech_stack` and `requirements`.
- **Why Project-Aware RAG**:
  - Generic scanners flood teams with irrelevant alerts (e.g., WordPress CVEs on a FastAPI app). Stack-filtered RAG ensures high signal-to-noise ratio and maps matched log signatures directly to `SECURITY` incidents.

### E. LangGraph AI RCA Agent (`backend/app/services/agents/`)
- **How it integrates**:
  - Triggered via `POST /api/v1/incidents/{id}/analyze`, `rca_graph.py` executes a 4-node **LangGraph `StateGraph`**:
    1. `triage_and_classify`
    2. `gather_context` (telemetry + deployment + K8s + security evidence)
    3. `root_cause_analysis` (calls **Gemini `gemini-3.5-flash-lite`** or **Ollama**, with automatic deterministic fallback if an LLM API is unreachable)
    4. `plan_remediation` (proposes `k8s_rollback`, `restart_pod`, `scale_deployment`, `revert_commit_pr`, `patch_cve`)
- **Why LangGraph + Fallback**:
  - A stateful graph enforces deterministic workflow steps, auditability (`reasoning_trace`), and structured JSON outputs—while the offline fallback guarantees the SRE control plane **never crashes** even if an external LLM API has a 404/rate-limit outage.

### F. Human-in-the-Loop (HITL) Gate, Executor & Postmortem (`approvals.py`, `remediation/`, `reports/`)
- **How it integrates**:
  - Proposed actions remain `pending` in PostgreSQL (`awaiting_approval` incident status).
  - An engineer reviews the RCA evidence in the **React Dashboard** (`localhost:5173`) and clicks **Approve** or **Reject** (`/api/v1/approvals/{id}/approve`).
  - `RemediationExecutor` executes the approved action (live K8s API patch/scale or safe simulated mode), resolves the incident, and writes an immutable `AuditLog`.
  - `PostmortemGenerator` compiles a blameless Markdown report (`POST /api/v1/incidents/{id}/postmortem`).
- **Why HITL**:
  - **Autonomous ≠ Unsupervised**. In production DevOps, an AI should never unilaterally roll back or scale production workloads without human sign-off and an audit trail.

### G. Persistence & Frontend (`PostgreSQL 16`, `React + Vite + Tailwind + Nginx`)
- **Why PostgreSQL + `JSON().with_variant(JSONB, "postgresql")`**:
  - Gives full `JSONB` indexing in production PostgreSQL while allowing `sqlite+aiosqlite` in-memory tests to run in <4 seconds in CI without external DB dependencies.
- **Why React + Vite + Nginx**:
  - Multi-stage `frontend/Dockerfile` compiles static assets and serves them via Nginx, reverse-proxying `/api/*` and `/health/*` to `backend:8000` with zero CORS friction.

### H. Production Deployment & DevSecOps CI/CD (`infra/k8s/`, `.github/workflows/ci-cd.yml`)
- **Kubernetes (`infra/k8s/`)**: Kustomize manifests with **least-privilege RBAC** (`ServiceAccount` + `Role` scoped strictly to `incident-ai` namespace for pods/events/deployments).
- **GitHub Actions**: Runs backend `pytest`, frontend `tsc + vite build`, **Trivy** filesystem scan, and Docker image builds on every push to `main`.
