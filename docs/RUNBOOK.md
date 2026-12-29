# Operations & Developer Runbook

## 1. Prerequisites
- Python 3.11+
- Docker Desktop (with Linux containers enabled; optionally enable Kubernetes in Settings -> Kubernetes for local K8s testing)
- Free Google Gemini API key (optional for Phase 1-3; used in Phase 4+ for LangGraph RCA)

## 2. Running Locally with Docker Compose
```powershell
# 1. Copy environment template
cp .env.example .env

# 2. Start PostgreSQL, OTel Collector, Prometheus, Alertmanager, Grafana, target-app, backend
docker compose -f infra/docker-compose.yml up -d --build
```

### Service URLs
- **Incident Intelligence API**: http://localhost:8000/docs
- **Target Orders Service**: http://localhost:8001/orders
- **Prometheus**: http://localhost:9090
- **Alertmanager**: http://localhost:9093
- **Grafana**: http://localhost:3000 (`admin` / `admin`)

## 3. Injecting a Simulated Fault (Chaos Testing)
```powershell
# Trigger 50% 500-errors and 1500ms latency on orders-service
curl -X POST "http://localhost:8001/chaos/configure?error_rate=0.5&latency_ms=1500"

# Clear chaos
curl -X POST "http://localhost:8001/chaos/configure?error_rate=0.0&latency_ms=0&db_down=false"
```

## 4. Running Backend Unit & Integration Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
