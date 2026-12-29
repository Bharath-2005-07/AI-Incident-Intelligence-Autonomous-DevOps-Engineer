import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.models.incident import Incident, RemediationAction, TelemetryEvent
from app.schemas.incident import IncidentCreate, IncidentOut, RemediationActionOut
from app.services.agents import RCAService
from app.services.reports import PostmortemGenerator

router = APIRouter(prefix="/api/v1/incidents", tags=["Incidents"])
rca_service = RCAService()


@router.get("", response_model=list[IncidentOut])
async def list_incidents(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
) -> list[Incident]:
    """List recent incidents ordered by creation time descending."""
    result = await db.execute(
        select(Incident).order_by(Incident.created_at.desc()).limit(limit)
    )
    return list(result.scalars().all())


@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_incident(
    payload: IncidentCreate,
    db: AsyncSession = Depends(get_db),
) -> Incident:
    """Create a new incident record."""
    incident = Incident(**payload.model_dump())
    db.add(incident)
    await db.commit()
    await db.refresh(incident)
    return incident


@router.get("/{incident_id}", response_model=IncidentOut)
async def get_incident(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> Incident:
    """Retrieve a single incident by ID."""
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.post("/{incident_id}/analyze")
async def analyze_incident(
    incident_id: uuid.UUID,
    namespace: str = "default",
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Run LangGraph AI Root Cause Analysis and propose remediations awaiting approval."""
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return await rca_service.analyze_incident(db, incident, namespace=namespace)


@router.get("/{incident_id}/actions", response_model=list[RemediationActionOut])
async def list_incident_actions(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> list[RemediationAction]:
    """List all proposed or executed remediation actions for an incident."""
    result = await db.execute(
        select(RemediationAction)
        .where(RemediationAction.incident_id == incident_id)
        .order_by(RemediationAction.created_at.desc())
    )
    return list(result.scalars().all())


@router.post("/{incident_id}/postmortem")
async def generate_postmortem(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Generate and persist a blameless Markdown post-incident report."""
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    ev_res = await db.execute(
        select(TelemetryEvent)
        .where(TelemetryEvent.incident_id == incident_id)
        .order_by(TelemetryEvent.created_at.asc())
    )
    act_res = await db.execute(
        select(RemediationAction)
        .where(RemediationAction.incident_id == incident_id)
        .order_by(RemediationAction.created_at.asc())
    )
    md = PostmortemGenerator.generate_markdown(
        incident, list(ev_res.scalars().all()), list(act_res.scalars().all())
    )
    incident.postmortem_markdown = md
    await db.commit()
    return {"incident_id": str(incident.id), "postmortem_markdown": md}


@router.get("/{incident_id}/postmortem")
async def get_postmortem(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Retrieve the generated post-incident report (or generate on demand if missing)."""
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    if not incident.postmortem_markdown:
        return await generate_postmortem(incident_id, db)
    return {"incident_id": str(incident.id), "postmortem_markdown": incident.postmortem_markdown}
