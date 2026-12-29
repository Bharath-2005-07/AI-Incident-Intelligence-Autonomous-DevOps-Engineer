# End-to-End Working & Deployment Guide

This guide explains **how AI Incident Intelligence works from end to end** and **how you can configure, connect, and deploy it** to your local machine, Docker Desktop, Kubernetes, or cloud platforms.

---

## 1. How the System Works End-to-End

1. **Telemetry & Event Collection**:
   - Your microservices emit **OpenTelemetry traces/metrics** to the OTel Collector (`4317/4318`) and expose `/metrics` for **Prometheus**.
   - **Alertmanager** forwards firing alerts to `POST /api/v1/webhooks/alertmanager`.
   - Application logs and custom metric snapshots can be streamed to `POST /api/v1/webhooks/logs` and `POST /api/v1/webhooks/metrics`.
   - **GitHub Actions** posts deployment metadata to `POST /api/v1/webhooks/deployments`.
   - **Trivy** vulnerability scans post JSON reports to `POST /api/v1/webhooks/security/trivy`.
2. **ML Anomaly Detection & Classification**:
   - `Drain3` mines log templates in real time and scores unseen/critical error patterns.
   - Rolling Z-score + `IsolationForest` detects latency (`p95`), error-rate, CPU, and memory spikes.
   - `IncidentClassifier` assigns severity (`P1`–`P4`) and category (`application`, `infrastructure`, `deployment`, `security`, `network`).
3. **Context Correlation & Project-Aware Security RAG**:
   - `DeploymentCorrelator` links the incident to recent deployments (within 60 minutes), failed CI runs, and risky file diffs.
   - `KubernetesMonitor` inspects pod phases (`CrashLoopBackOff`, `OOMKilled`), restart counts, and cluster warning events.
   - `ProjectSecurityRAG` (`POST /api/v1/security/threat-check`) filters OWASP Top 10, CSRF, and optional live CISA KEV advisories **strictly for your project's tech stack and requirements**.
4. **LangGraph AI Root Cause Analysis (RCA)**:
   - `POST /api/v1/incidents/{id}/analyze` runs a 4-node **LangGraph** state machine (`triage_and_classify` -> `gather_context` -> `root_cause_analysis` -> `plan_remediation`) using **Gemini** (free tier), local **Ollama**, or offline deterministic mode.
   - Produces probable root causes, confidence score, evidence citations, and proposed remediation actions (`k8s_rollback`, `restart_pod`, `scale_deployment`, `revert_commit_pr`, `patch_cve`).
5. **Human-in-the-Loop (HITL) Approval & Remediation**:
   - Proposed actions wait in `pending` state. An SRE reviews them in the **React Dashboard** (or via `/api/v1/approvals/{action_id}/approve`) before any infrastructure change is executed.
6. **Blameless Postmortem Generation**:
   - `POST /api/v1/incidents/{id}/postmortem` compiles a structured Markdown report with Executive Summary, RCA, Telemetry Timeline, Approvals, and Action Items.

---

## 2. Configuration (`.env`)

Copy the template and fill in your credentials:
```powershell
cp .env.example .env
```

Key variables:
- **`LLM_PROVIDER`**: `gemini` (recommended free cloud tier), `ollama` (100% local), or `mock`.
- **`GEMINI_API_KEY`**: Get a free key from Google AI Studio and set it in `.env`.
- **`DATABASE_URL`**: Defaults to PostgreSQL in Docker Compose (`postgresql+asyncpg://incident_ai:incident_ai_secret@postgres:5432/incident_intelligence`).
- **`GITHUB_TOKEN` & `GITHUB_REPO`**: Optional, for fetching live GitHub Actions workflow run details.

---

## 3. Running Locally (Docker Compose)

1. Open **Docker Desktop** and ensure the Linux engine is running.
2. Start the full 8-container stack (`postgres`, `otel-collector`, `prometheus`, `alertmanager`, `grafana`, `target-app`, `backend`, `frontend`):
   ```powershell
   docker compose -f infra/docker-compose.yml up -d --build
   ```
3. Open the **SRE Command Dashboard**: `http://localhost:5173`
   - Click **Simulate Incident** -> **Run AI RCA** -> **Approve** -> **Postmortem**.
   - Open **Grafana** (`http://localhost:3000`, `admin`/`admin`) to view live metrics.

---

## 4. Deploying to Kubernetes (Docker Desktop K8s / Kind / EKS / GKE)

1. **Enable Kubernetes** in Docker Desktop (*Settings -> Kubernetes -> Enable Kubernetes*), or connect `kubectl` to your cloud cluster (EKS/GKE/AKS).
2. Build local images (for Docker Desktop K8s):
   ```powershell
   docker build -t ai-incident-intelligence-backend:latest ./backend
   docker build -t ai-incident-intelligence-frontend:latest ./frontend
   docker build -t ai-incident-intelligence-target:latest ./target-app
   ```
3. Update secrets in [backend.yaml](file:///c:/Users/bhara/Desktop/Antigravity/AI%20Incident%20Intelligence/infra/k8s/backend.yaml) (`gemini-api-key`, `postgres-password`), then apply with Kustomize:
   ```powershell
   kubectl apply -k infra/k8s/
   kubectl get pods -n incident-ai
   ```
4. Access the UI via `kubectl port-forward -n incident-ai svc/frontend 5173:80`.

---

## 5. Connecting Your Own Applications & CI/CD

- **Metrics & Alerts**: Add your service's `/metrics` endpoint to `infra/prometheus/prometheus.yml`.
- **GitHub Actions Deployments**: Add a final step in your app's deploy workflow:
  ```bash
  curl -X POST https://<your-incident-ai-host>/api/v1/webhooks/deployments \
    -H "Content-Type: application/json" \
    -d '{"service_name":"my-app","commit_sha":"'"$GITHUB_SHA"'","ci_status":"success"}'
  ```
- **Trivy Scans**: Pipe Trivy JSON output to `POST /api/v1/webhooks/security/trivy`.
