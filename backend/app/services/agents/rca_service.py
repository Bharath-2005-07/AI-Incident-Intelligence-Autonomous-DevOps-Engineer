from dataclasses import asdict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.context import k8s_monitor
from app.models.incident import (
    ActionStatus,
    AuditLog,
    Incident,
    IncidentStatus,
    RemediationAction,
    TelemetryEvent,
)
from app.services.agents.rca_graph import rca_graph
from app.services.cicd import DeploymentCorrelator


class RCAService:
    """Orchestrates LangGraph Root Cause Analysis and persists proposed actions."""

    def __init__(self) -> None:
        self.correlator = DeploymentCorrelator(lookback_minutes=60)

    async def analyze_incident(
        self, db: AsyncSession, incident: Incident, namespace: str = "default"
    ) -> dict:
        """Gather context, run LangGraph RCA, save findings & pending remediation actions."""
        incident.status = IncidentStatus.INVESTIGATING
        await db.flush()

        ev_res = await db.execute(
            select(TelemetryEvent)
            .where(TelemetryEvent.incident_id == incident.id)
            .order_by(TelemetryEvent.created_at.desc())
            .limit(20)
        )
        telemetry_events = [
            {
                "event_type": e.event_type,
                "anomaly_score": e.anomaly_score,
                "raw_message": e.raw_message,
                "metadata": e.metadata_json,
            }
            for e in ev_res.scalars().all()
        ]

        sec_res = await db.execute(
            select(TelemetryEvent)
            .where(
                TelemetryEvent.service_name == incident.service_name,
                TelemetryEvent.event_type == "security",
            )
            .order_by(TelemetryEvent.created_at.desc())
            .limit(5)
        )
        security_findings = [
            {"message": s.raw_message, "metadata": s.metadata_json}
            for s in sec_res.scalars().all()
        ]

        corr = await self.correlator.correlate_incident(db, incident)
        deployment_context = {
            "correlated": corr.correlated,
            "confidence": corr.confidence,
            "reasons": corr.reasons,
            "commit_sha": corr.deployment.commit_sha if corr.deployment else None,
            "commit_message": corr.deployment.commit_message if corr.deployment else None,
        }

        k8s_health = asdict(k8s_monitor.get_service_health(incident.service_name, namespace=namespace))

        final_state = await rca_graph.ainvoke(
            {
                "incident_id": str(incident.id),
                "service_name": incident.service_name,
                "title": incident.title,
                "description": incident.description,
                "telemetry_events": telemetry_events,
                "deployment_context": deployment_context,
                "k8s_health": k8s_health,
                "security_findings": security_findings,
                "reasoning_trace": [],
            }
        )

        incident.root_cause_summary = final_state.get("root_cause_summary")
        incident.rca_confidence = final_state.get("confidence")
        incident.rca_details = {
            "root_causes": final_state.get("root_causes", []),
            "evidence": final_state.get("evidence", []),
            "reasoning_trace": final_state.get("reasoning_trace", []),
            "deployment_context": deployment_context,
            "k8s_healthy": k8s_health.get("healthy"),
        }
        incident.status = IncidentStatus.AWAITING_APPROVAL

        created_actions: list[RemediationAction] = []
        for act in final_state.get("proposed_actions", []):
            action_row = RemediationAction(
                incident_id=incident.id,
                action_type=act["action_type"],
                target_resource=act["target_resource"],
                description=act["description"],
                parameters=act.get("parameters", {}),
                risk_level=act.get("risk_level", "medium"),
                status=ActionStatus.PENDING,
            )
            db.add(action_row)
            created_actions.append(action_row)

        db.add(
            AuditLog(
                actor="langgraph-rca-agent",
                action="rca_completed",
                resource_type="incident",
                resource_id=str(incident.id),
                details={
                    "confidence": incident.rca_confidence,
                    "actions_proposed": len(created_actions),
                },
            )
        )
        await db.commit()
        for a in created_actions:
            await db.refresh(a)

        return {
            "incident_id": str(incident.id),
            "status": incident.status.value,
            "root_cause_summary": incident.root_cause_summary,
            "rca_confidence": incident.rca_confidence,
            "rca_details": incident.rca_details,
            "proposed_actions": [
                {
                    "id": str(a.id),
                    "action_type": a.action_type,
                    "target_resource": a.target_resource,
                    "description": a.description,
                    "risk_level": a.risk_level,
                    "status": a.status.value,
                }
                for a in created_actions
            ],
        }
