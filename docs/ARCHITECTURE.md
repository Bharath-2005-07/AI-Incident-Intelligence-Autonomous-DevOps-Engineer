# System Architecture — AI Incident Intelligence & Autonomous DevOps Engineer

## 1. High-Level Architecture

```mermaid
flowchart TB
    subgraph Sources["Monitored Workloads & CI/CD"]
        APP["Target Microservices\n(FastAPI + OpenTelemetry)"]
        K8S["Kubernetes Cluster\n(Pods, Events, Deployments)"]
        GHA["GitHub Actions\n(CI/CD Runs & Commits)"]
        TRIVY["Trivy / DevSecOps\n(CVE & Image Scans)"]
    end

    subgraph Observability["Observability Pipeline"]
        OTEL["OpenTelemetry Collector"]
        PROM["Prometheus\n(Metrics & Alert Rules)"]
        AM["Alertmanager"]
        GRAF["Grafana\n(SRE Dashboards)"]
    end

    subgraph Platform["AI Incident Intelligence Backend (FastAPI)"]
        WH["Webhook & Ingestion API\n(/logs, /metrics, /alertmanager, /deployments, /security)"]
        ML["ML Anomaly Engine\n(Drain3 + IsolationForest + Classifier)"]
        CORR["Context & Correlator\n(CI/CD + K8s Monitor + Security)"]
        LG["LangGraph RCA Agent\n(Phase 4)"]
        HITL["HITL Approval & Executor\n(Phase 5)"]
    end

    subgraph Storage["Persistence"]
        PG[("PostgreSQL 16\n(Incidents, Telemetry, Deployments, Actions, AuditLog)")]
    end

    APP -->|OTLP gRPC| OTEL
    OTEL --> PROM
    APP -->|/metrics| PROM
    PROM --> GRAF
    PROM --> AM
    AM -->|Webhook| WH
    GHA -->|Webhook| WH
    TRIVY -->|Webhook| WH
    K8S <-->|k8s client| CORR

    WH --> ML
    ML --> PG
    CORR --> PG
    PG <--> LG
    LG --> HITL
    HITL -->|Approved Actions| K8S
```

## 2. Database Entity Relationship

```mermaid
erDiagram
    INCIDENTS ||--o{ TELEMETRY_EVENTS : "triggered by"
    INCIDENTS ||--o{ REMEDIATION_ACTIONS : "proposes"
    DEPLOYMENT_RECORDS ||--o{ INCIDENTS : "correlates to"

    INCIDENTS {
        uuid id PK
        string title
        string service_name
        enum severity "P1 | P2 | P3 | P4"
        enum status "open | investigating | awaiting_approval | remediating | resolved"
        enum category "application | infrastructure | deployment | security | network"
        string source
        text root_cause_summary
        float rca_confidence
        json rca_details
        uuid correlated_deployment_id FK
    }

    TELEMETRY_EVENTS {
        uuid id PK
        uuid incident_id FK
        string service_name
        string event_type "log | metric | alert | k8s | security"
        float anomaly_score
        text raw_message
        json metadata_json
    }

    DEPLOYMENT_RECORDS {
        uuid id PK
        string service_name
        string environment
        string commit_sha
        string image_tag
        string workflow_run_id
        string ci_status
        string author
        json changed_files
    }

    REMEDIATION_ACTIONS {
        uuid id PK
        uuid incident_id FK
        string action_type
        string target_resource
        string risk_level
        enum status "pending | approved | rejected | executed | failed"
        string approved_by
    }

    AUDIT_LOGS {
        int id PK
        string actor
        string action
        string resource_type
        string resource_id
        json details
    }
```

## 3. Component Responsibilities

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| **API Gateway** | `backend/app/api/` | Health probes, Incident CRUD, Webhooks, Context & Correlation APIs |
| **ML Anomaly Engine** | `backend/app/services/anomaly/` | Drain3 log template mining, IsolationForest + Z-score metrics, P1-P4 classifier |
| **CI/CD Correlator** | `backend/app/services/cicd/` | Deployment tracking, commit-to-incident correlation, GitHub Actions log fetch |
| **K8s Health Monitor** | `backend/app/services/k8s/` | Pod status, CrashLoopBackOff/OOMKilled detection, cluster event inspection |
| **DevSecOps Scanner** | `backend/app/services/security/` | Trivy CVE ingestion, critical vulnerability alerting, log threat detection |
| **Target Service** | `target-app/` | Instrumented `orders-service` with `/chaos/configure` fault injection |
