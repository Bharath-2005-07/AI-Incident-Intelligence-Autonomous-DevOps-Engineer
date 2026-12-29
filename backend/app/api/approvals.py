import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.incident import (
    ActionStatus,
    AuditLog,
    Incident,
    IncidentStatus,
    RemediationAction,
)
from app.schemas.incident import RemediationActionOut
from app.services.remediation import RemediationExecutor

router = APIRouter(prefix="/api/v1/approvals", tags=["HITL Approvals"])
executor = RemediationExecutor()


class ApprovalDecisionIn(BaseModel):
    actor: str = "sre-oncall"
    reason: str = ""


@router.get("/pending", response_model=list[RemediationActionOut])
async def list_pending_approvals(
    db: AsyncSession = Depends(get_db),
) -> list[RemediationAction]:
    """List all remediation actions awaiting Human-in-the-Loop approval."""
    res = await db.execute(
        select(RemediationAction)
        .where(RemediationAction.status == ActionStatus.PENDING)
        .order_by(RemediationAction.created_at.desc())
    )
    return list(res.scalars().all())


@router.post("/{action_id}/approve")
async def approve_and_execute(
    action_id: uuid.UUID,
    payload: ApprovalDecisionIn,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Approve a pending remediation action, execute it, and resolve the incident on success."""
    action = await db.get(RemediationAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found")
    if action.status != ActionStatus.PENDING:
        raise HTTPException(
            status_code=400, detail=f"Action is already '{action.status.value}'"
        )

    action.status = ActionStatus.APPROVED
    action.approved_by = payload.actor
    await db.flush()

    result = executor.execute(action)
    action.status = ActionStatus.EXECUTED if result.success else ActionStatus.FAILED
    action.execution_output = result.output
    action.executed_at = datetime.now(UTC)

    incident = await db.get(Incident, action.incident_id)
    if incident and result.success:
        incident.status = IncidentStatus.RESOLVED
        incident.resolved_at = datetime.now(UTC)

    db.add(
        AuditLog(
            actor=payload.actor,
            action="remediation_approved_and_executed",
            resource_type="remediation_action",
            resource_id=str(action.id),
            details={
                "incident_id": str(action.incident_id),
                "action_type": action.action_type,
                "success": result.success,
                "mode": result.mode,
            },
        )
    )
    await db.commit()
    await db.refresh(action)

    return {
        "action_id": str(action.id),
        "incident_id": str(action.incident_id),
        "status": action.status.value,
        "approved_by": action.approved_by,
        "execution_mode": result.mode,
        "execution_output": action.execution_output,
        "incident_status": incident.status.value if incident else None,
    }


@router.post("/{action_id}/reject")
async def reject_action(
    action_id: uuid.UUID,
    payload: ApprovalDecisionIn,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Reject a proposed remediation action with an audit trail."""
    action = await db.get(RemediationAction, action_id)
    if not action:
        raise HTTPException(status_code=404, detail="Remediation action not found")
    if action.status != ActionStatus.PENDING:
        raise HTTPException(
            status_code=400, detail=f"Action is already '{action.status.value}'"
        )

    action.status = ActionStatus.REJECTED
    action.approved_by = payload.actor
    action.execution_output = f"Rejected by {payload.actor}: {payload.reason or 'No reason provided'}"

    db.add(
        AuditLog(
            actor=payload.actor,
            action="remediation_rejected",
            resource_type="remediation_action",
            resource_id=str(action.id),
            details={"reason": payload.reason},
        )
    )
    await db.commit()

    return {
        "action_id": str(action.id),
        "status": action.status.value,
        "rejected_by": payload.actor,
        "reason": payload.reason,
    }
