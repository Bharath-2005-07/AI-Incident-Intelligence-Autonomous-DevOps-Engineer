# Real-Environment Testing & Project Integration Guide

Use this checklist to verify **every feature end-to-end** in a real local/Docker/Kubernetes environment and to attach your own applications to **AI Incident Intelligence**.

---

## Part 1: Prerequisites & Startup

1. **Start Docker Desktop** and verify it is running (`docker ps` works without error).
2. **Create `.env`** from `.env.example` and add your free **Google Gemini API key** (from Google AI Studio):
   ```powershell
   cp .env.example .env
   ```
   Set `LLM_PROVIDER=gemini` and `GEMINI_API_KEY=<your-key>` (or `LLM_PROVIDER=ollama` if running Ollama locally).
3. **Launch the full 8-container stack**:
   ```powershell
   docker compose -f infra/docker-compose.yml up -d --build
   ```
4. **Verify all endpoints are healthy**:
   - Dashboard UI: `http://localhost:5173`
   - Backend Swagger: `http://localhost:8000/docs`
   - Health / DB Readiness: `http://localhost:8000/health/ready` -> `{"status":"ready","database":"connected"}`
   - Target Orders Service: `http://localhost:8001/orders`
   - Prometheus: `http://localhost:9090/targets` (confirm `orders-service` & `incident-intelligence-backend` are `UP`)
   - Grafana: `http://localhost:3000` (`admin` / `admin`) -> Dashboards -> *Orders Service & AI SRE Overview*

---

## Part 2: Complete Functionality Verification Checklist

### Scenario 1: Chaos Injection -> Prometheus Alert -> Alertmanager -> Incident
1. Inject 50% 5xx errors and 1.5s latency into `orders-service`:
   ```powershell
   Invoke-RestMethod -Method Post "http://localhost:8001/chaos/configure?error_rate=0.5&latency_ms=1500"
   ```
2. Generate traffic for ~30 seconds so Prometheus evaluates `HighHttpErrorRate`:
   ```powershell
   1..30 | ForEach-Object { try { Invoke-WebRequest "http://localhost:8001/orders" -UseBasicParsing | Out-Null } catch {} }
   ```
3. **Verify**:
   - Prometheus (`http://localhost:9090/alerts`) shows `HighHttpErrorRate` firing.
   - Alertmanager (`http://localhost:9093`) sends a webhook to `/api/v1/webhooks/alertmanager`.
   - The Dashboard (`http://localhost:5173`) shows a new `P1` incident.
4. Clear chaos when done:
   ```powershell
   Invoke-RestMethod -Method Post "http://localhost:8001/chaos/configure?error_rate=0.0&latency_ms=0&db_down=false"
   ```

### Scenario 2: ML Log Anomaly Detection (`Drain3`)
Send an unseen `FATAL` stack trace to `/api/v1/webhooks/logs`:
```powershell
Invoke-RestMethod -Method Post "http://localhost:8000/api/v1/webhooks/logs" -ContentType "application/json" -Body '{
  "logs": [
    {"service_name": "orders-service", "level": "FATAL", "message": "OOMKilled: container exceeded 512Mi memory limit"}
  ]
}'
```
**Verify**: Returns `anomalies_detected: 1` and creates a `P1` `infrastructure` incident.

### Scenario 3: ML Metric Anomaly Detection (`IsolationForest` + Z-Score)
Send a metric spike to `/api/v1/webhooks/metrics`:
```powershell
Invoke-RestMethod -Method Post "http://localhost:8000/api/v1/webhooks/metrics" -ContentType "application/json" -Body '{
  "service_name": "orders-service", "latency_p95_ms": 2800, "error_rate": 0.35, "cpu_pct": 94, "memory_pct": 92
}'
```
**Verify**: Returns `anomalies_detected: 1` and opens a `P1` incident.

### Scenario 4: CI/CD Deployment Correlation
Record a deployment with a risky file change, then correlate an incident:
```powershell
Invoke-RestMethod -Method Post "http://localhost:8000/api/v1/webhooks/deployments" -ContentType "application/json" -Body '{
  "service_name": "orders-service", "commit_sha": "abc1234", "ci_status": "failure",
  "author": "bharath", "commit_message": "Update DB pool", "changed_files": ["backend/app/core/config.py"]
}'
```
**Verify**: Calling `POST /api/v1/incidents/{id}/correlate` links `commit_sha: abc1234` with confidence >= 0.7.

### Scenario 5: Trivy Security CVE Ingestion
```powershell
Invoke-RestMethod -Method Post "http://localhost:8000/api/v1/webhooks/security/trivy" -ContentType "application/json" -Body '{
  "service_name": "orders-service",
  "report": {"Results": [{"Target": "orders:v2", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2025-1111", "PkgName": "openssl", "InstalledVersion": "1.1.1", "FixedVersion": "3.0.14", "Severity": "CRITICAL"}
  ]}]}
}'
```
**Verify**: Opens a `P1` `security` incident.

### Scenario 6: Project-Aware Security Threat RAG (OWASP Top 10 / CSRF / CISA KEV)
In the Dashboard (`http://localhost:5173`) -> **Security Threat RAG** tab:
1. Enter your project's `tech_stack` (e.g., `python, fastapi, postgresql, react`) and `requirements` (`csrf, jwt, ssrf`).
2. Optionally check **Sync live trending CVEs from CISA KEV feed**.
3. Click **Run Project Threat RAG Check**.
**Verify**: Only threats relevant to your stack (e.g. `OWASP-CSRF`, `OWASP-A10`, `OWASP-A03-SQLI`) are checked; irrelevant stacks (e.g. PHP/WordPress) are excluded; matching log lines automatically open `SECURITY` incidents.

### Scenario 7: LangGraph AI RCA -> HITL Approval -> Postmortem
1. In the **Incidents & AI RCA** tab, select any open incident and click **Run AI RCA**.
2. **Verify**: LangGraph reasoning trace, root cause summary, confidence score, and `pending` remediation actions appear.
3. Click **Approve** on an action (or test **Reject** on another).
4. **Verify**: Action transitions to `executed`, incident becomes `resolved`, and clicking **Postmortem** renders the full blameless Markdown report.

---

## Part 3: How to Attach Any External Project

You can monitor **any** microservice (Python, Node.js, Go, Java, etc.) in 4 steps:

1. **Metrics**: Expose `/metrics` in your app and add a scrape job in `infra/prometheus/prometheus.yml`:
   ```yaml
   - job_name: "my-custom-service"
     static_configs:
       - targets: ["host.docker.internal:9000"]
         labels:
           service: "my-custom-service"
   ```
2. **OpenTelemetry Traces**: Point your app's OTel SDK to `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317`.
3. **CI/CD Deployments**: Add a `curl` step to your GitHub Actions workflow posting to `POST /api/v1/webhooks/deployments`.
4. **Security Scans & Threat RAG**:
   - Post Trivy JSON reports to `POST /api/v1/webhooks/security/trivy`.
   - Call `POST /api/v1/security/threat-check` with your project's `tech_stack` and `requirements` to run stack-specific OWASP/CSRF checks.
5. **Kubernetes Live Monitoring (Optional)**:
   Enable Kubernetes in Docker Desktop (*Settings -> Kubernetes -> Enable Kubernetes*) and deploy with:
   ```powershell
   kubectl apply -k infra/k8s/
   ```
