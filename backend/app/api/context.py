import uuid
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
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
from app.schemas.incident import SecurityThreatCheckIn
from app.services.cicd import DeploymentCorrelator
from app.services.k8s import KubernetesMonitor
from app.services.security import ProjectSecurityRAG

router = APIRouter(prefix="/api/v1", tags=["Context & Correlation"])

k8s_monitor = KubernetesMonitor()
correlator = DeploymentCorrelator(lookback_minutes=60)
security_rag = ProjectSecurityRAG()


@router.get("/context/service/{service_name}")
async def get_service_context(
    service_name: str,
    namespace: str = "default",
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Return unified Kubernetes pod health, recent deployments, and security telemetry."""
    k8s_health = k8s_monitor.get_service_health(service_name, namespace=namespace)

    dep_res = await db.execute(
        select(DeploymentRecord)
        .where(DeploymentRecord.service_name == service_name)
        .order_by(DeploymentRecord.deployed_at.desc())
        .limit(5)
    )
    deployments = [
        {
            "id": str(d.id),
            "commit_sha": d.commit_sha,
            "image_tag": d.image_tag,
            "ci_status": d.ci_status,
            "author": d.author,
            "commit_message": d.commit_message,
            "changed_files": d.changed_files,
            "deployed_at": d.deployed_at.isoformat() if d.deployed_at else None,
        }
        for d in dep_res.scalars().all()
    ]

    sec_res = await db.execute(
        select(TelemetryEvent)
        .where(
            TelemetryEvent.service_name == service_name,
            TelemetryEvent.event_type == "security",
        )
        .order_by(TelemetryEvent.created_at.desc())
        .limit(5)
    )
    security_events = [
        {"id": str(e.id), "message": e.raw_message, "metadata": e.metadata_json}
        for e in sec_res.scalars().all()
    ]

    return {
        "service_name": service_name,
        "kubernetes": asdict(k8s_health),
        "recent_deployments": deployments,
        "security_findings": security_events,
    }


@router.post("/incidents/{incident_id}/correlate")
async def correlate_incident(
    incident_id: uuid.UUID,
    namespace: str = "default",
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Correlate an incident with recent CI/CD deployments and live/simulated K8s health."""
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    corr = await correlator.correlate_incident(db, incident)
    k8s_health = k8s_monitor.get_service_health(incident.service_name, namespace=namespace)

    db.add(
        AuditLog(
            actor="correlator-engine",
            action="incident_correlated",
            resource_type="incident",
            resource_id=str(incident.id),
            details={
                "deployment_correlated": corr.correlated,
                "confidence": corr.confidence,
                "k8s_healthy": k8s_health.healthy,
            },
        )
    )
    await db.commit()

    return {
        "incident_id": str(incident.id),
        "service_name": incident.service_name,
        "deployment_correlation": {
            "correlated": corr.correlated,
            "confidence": corr.confidence,
            "reasons": corr.reasons,
            "deployment_id": str(corr.deployment.id) if corr.deployment else None,
            "commit_sha": corr.deployment.commit_sha if corr.deployment else None,
            "commit_message": corr.deployment.commit_message if corr.deployment else None,
        },
        "kubernetes": asdict(k8s_health),
    }


@router.post("/security/threat-check")
async def run_project_security_threat_check(
    payload: SecurityThreatCheckIn,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Retrieve project-specific OWASP/CSRF/trending threats via RAG and scan sample logs."""
    live_count = 0
    if payload.sync_live_feeds:
        live_count = await security_rag.sync_trending_cisa_kev(limit=10)

    report = security_rag.retrieve_and_check(
        service_name=payload.service_name,
        tech_stack=payload.tech_stack,
        requirements=payload.requirements,
        sample_logs=payload.sample_logs,
        top_k=payload.top_k,
    )
    report.live_feed_count = live_count

    created_incidents: list[str] = []
    for match in report.relevant_advisories:
        if not match.matched_in_logs:
            continue
        sev = IncidentSeverity.P1 if match.severity == "CRITICAL" else IncidentSeverity.P2
        inc = Incident(
            title=f"[{match.advisory_id}] {payload.service_name}: {match.name}",
            description=f"Matched in logs: {match.matched_log_excerpt}\nRemediation: {match.remediation}",
            service_name=payload.service_name,
            severity=sev,
            category=IncidentCategory.SECURITY,
            source="security_rag",
        )
        db.add(inc)
        await db.flush()
        db.add(
            TelemetryEvent(
                incident_id=inc.id,
                service_name=payload.service_name,
                event_type="security",
                anomaly_score=0.92 if match.severity == "CRITICAL" else 0.80,
                raw_message=match.matched_log_excerpt or match.name,
                metadata_json={"advisory_id": match.advisory_id, "remediation": match.remediation},
            )
        )
        created_incidents.append(str(inc.id))

    if created_incidents:
        await db.commit()

    return {
        **asdict(report),
        "incidents_created": created_incidents,
    }
