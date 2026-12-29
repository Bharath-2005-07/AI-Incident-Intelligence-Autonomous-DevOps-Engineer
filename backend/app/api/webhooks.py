import logging
import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.incident import (
    AuditLog,
    DeploymentRecord,
    Incident,
    IncidentCategory,
    IncidentSeverity,
    TelemetryEvent,
)
from app.schemas.incident import (
    AlertmanagerWebhookPayload,
    DeploymentOut,
    DeploymentWebhookIn,
    IngestionResponse,
    LogBatchIn,
    MetricPointIn,
    TrivyScanIn,
)
from app.services.anomaly import (
    IncidentClassifier,
    LogAnomalyDetector,
    MetricAnomalyDetector,
)
from app.services.security import SecurityDetector

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/webhooks", tags=["Webhooks"])

log_detector = LogAnomalyDetector()
metric_detector = MetricAnomalyDetector()


async def _create_incident_with_audit(
    db: AsyncSession,
    *,
    title: str,
    description: str,
    service_name: str,
    severity: IncidentSeverity,
    category,
    source: str,
    event_type: str,
    raw_message: str,
    anomaly_score: float | None,
    metadata_json: dict,
) -> uuid.UUID:
    """Create an Incident, attach its triggering TelemetryEvent, and write an AuditLog."""
    incident = Incident(
        title=title,
        description=description,
        service_name=service_name,
        severity=severity,
        category=category,
        source=source,
    )
    db.add(incident)
    await db.flush()

    telemetry = TelemetryEvent(
        incident_id=incident.id,
        service_name=service_name,
        event_type=event_type,
        anomaly_score=anomaly_score,
        raw_message=raw_message,
        metadata_json=metadata_json,
    )
    db.add(telemetry)

    audit = AuditLog(
        actor="anomaly-engine",
        action="incident_created",
        resource_type="incident",
        resource_id=str(incident.id),
        details={"source": source, "severity": severity.value, "category": category.value},
    )
    db.add(audit)
    return incident.id


@router.post("/alertmanager")
async def receive_alertmanager(
    payload: AlertmanagerWebhookPayload,
    db: AsyncSession = Depends(get_db),
) -> dict[str, int | str]:
    """Receive Prometheus Alertmanager alerts and record classified incidents."""
    created_count = 0
    for alert in payload.alerts:
        if alert.status != "firing":
            continue

        service_name = alert.labels.get("service", alert.labels.get("job", "unknown-service"))
        alert_name = alert.labels.get("alertname", "PrometheusAlert")
        summary = alert.annotations.get("summary", f"Alert {alert_name} firing on {service_name}")
        description = alert.annotations.get("description", summary)

        inferred_sev, category = IncidentClassifier.classify(
            f"{alert_name} {summary} {description}", anomaly_score=0.85
        )
        sev_raw = alert.labels.get("severity", "").upper()
        severity = (
            IncidentSeverity(sev_raw)
            if sev_raw in IncidentSeverity._value2member_map_
            else inferred_sev
        )

        incident_id = await _create_incident_with_audit(
            db,
            title=f"[{alert_name}] {service_name}",
            description=description,
            service_name=service_name,
            severity=severity,
            category=category,
            source="prometheus",
            event_type="alert",
            raw_message=summary,
            anomaly_score=0.85,
            metadata_json={"labels": alert.labels, "annotations": alert.annotations},
        )
        created_count += 1
        logger.info("Recorded incident %s from alert %s", incident_id, alert_name)

    await db.commit()
    return {"status": "received", "incidents_created": created_count}


@router.post("/logs", response_model=IngestionResponse)
async def ingest_logs(
    payload: LogBatchIn,
    db: AsyncSession = Depends(get_db),
) -> IngestionResponse:
    """Ingest a batch of logs, run Drain3 anomaly detection, and open incidents on anomalies."""
    anomalies = 0
    created_ids: list[uuid.UUID] = []

    for entry in payload.logs:
        result = log_detector.score_log(entry.service_name, entry.level, entry.message)
        if result.is_anomaly:
            anomalies += 1
            severity, category = IncidentClassifier.classify(
                f"{entry.level} {entry.message}", anomaly_score=result.score
            )
            incident_id = await _create_incident_with_audit(
                db,
                title=f"[Log Anomaly] {entry.service_name}: {result.reason}",
                description=f"Template: {result.template}\nMessage: {entry.message}",
                service_name=entry.service_name,
                severity=severity,
                category=category,
                source="ml_log_detector",
                event_type="log",
                raw_message=entry.message,
                anomaly_score=result.score,
                metadata_json={
                    "level": entry.level,
                    "template": result.template,
                    "cluster_id": result.cluster_id,
                    "reason": result.reason,
                    **entry.metadata,
                },
            )
            created_ids.append(incident_id)
        else:
            db.add(
                TelemetryEvent(
                    service_name=entry.service_name,
                    event_type="log",
                    anomaly_score=result.score,
                    raw_message=entry.message,
                    metadata_json={
                        "level": entry.level,
                        "template": result.template,
                        "cluster_id": result.cluster_id,
                    },
                )
            )

    await db.commit()
    return IngestionResponse(
        status="processed",
        events_processed=len(payload.logs),
        anomalies_detected=anomalies,
        incidents_created=created_ids,
    )


@router.post("/metrics", response_model=IngestionResponse)
async def ingest_metrics(
    payload: MetricPointIn,
    db: AsyncSession = Depends(get_db),
) -> IngestionResponse:
    """Ingest a service metric snapshot and detect spikes via Z-score + IsolationForest."""
    result = metric_detector.evaluate(
        service_name=payload.service_name,
        latency_p95_ms=payload.latency_p95_ms,
        error_rate=payload.error_rate,
        cpu_pct=payload.cpu_pct,
        memory_pct=payload.memory_pct,
    )

    created_ids: list[uuid.UUID] = []
    anomalies = 1 if result.is_anomaly else 0
    summary = (
        f"p95={payload.latency_p95_ms}ms, err={payload.error_rate:.2%}, "
        f"cpu={payload.cpu_pct}%, mem={payload.memory_pct}%"
    )

    if result.is_anomaly:
        severity, category = IncidentClassifier.classify(
            result.reason,
            anomaly_score=result.score,
            error_rate=payload.error_rate,
        )
        incident_id = await _create_incident_with_audit(
            db,
            title=f"[Metric Anomaly] {payload.service_name}: {result.reason}",
            description=f"Metrics snapshot: {summary}",
            service_name=payload.service_name,
            severity=severity,
            category=category,
            source="ml_metric_detector",
            event_type="metric",
            raw_message=summary,
            anomaly_score=result.score,
            metadata_json={"reason": result.reason, **payload.model_dump()},
        )
        created_ids.append(incident_id)
    else:
        db.add(
            TelemetryEvent(
                service_name=payload.service_name,
                event_type="metric",
                anomaly_score=result.score,
                raw_message=summary,
                metadata_json=payload.model_dump(),
            )
        )

    await db.commit()
    return IngestionResponse(
        status="processed",
        events_processed=1,
        anomalies_detected=anomalies,
        incidents_created=created_ids,
    )


@router.post("/deployments", response_model=DeploymentOut)
async def ingest_deployment(
    payload: DeploymentWebhookIn,
    db: AsyncSession = Depends(get_db),
) -> DeploymentRecord:
    """Record a CI/CD deployment or GitHub Actions run for incident correlation."""
    record = DeploymentRecord(**payload.model_dump())
    db.add(record)
    await db.flush()

    db.add(
        AuditLog(
            actor=payload.author,
            action="deployment_recorded",
            resource_type="deployment",
            resource_id=str(record.id),
            details={"service": payload.service_name, "ci_status": payload.ci_status},
        )
    )
    await db.commit()
    await db.refresh(record)
    return record


@router.post("/security/trivy", response_model=IngestionResponse)
async def ingest_trivy_scan(
    payload: TrivyScanIn,
    db: AsyncSession = Depends(get_db),
) -> IngestionResponse:
    """Ingest a Trivy vulnerability scan JSON report and open incidents for CRITICAL/HIGH CVEs."""
    findings = SecurityDetector.parse_trivy_report(payload.report)
    created_ids: list[uuid.UUID] = []

    for finding in findings:
        sev = IncidentSeverity.P1 if finding.severity == "CRITICAL" else IncidentSeverity.P2
        incident_id = await _create_incident_with_audit(
            db,
            title=f"[Security CVE] {payload.service_name}: {finding.title}",
            description=finding.description,
            service_name=payload.service_name,
            severity=sev,
            category=IncidentCategory.SECURITY,
            source="trivy_scanner",
            event_type="security",
            raw_message=finding.description,
            anomaly_score=0.95 if finding.severity == "CRITICAL" else 0.80,
            metadata_json={
                "package": finding.package_name,
                "fixed_version": finding.fixed_version,
                "cve_severity": finding.severity,
            },
        )
        created_ids.append(incident_id)

    await db.commit()
    return IngestionResponse(
        status="processed",
        events_processed=len(findings),
        anomalies_detected=len(findings),
        incidents_created=created_ids,
    )
