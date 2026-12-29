import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.incident import (
    ActionStatus,
    IncidentCategory,
    IncidentSeverity,
    IncidentStatus,
)


class IncidentCreate(BaseModel):
    title: str
    description: str = ""
    service_name: str
    severity: IncidentSeverity = IncidentSeverity.P3
    category: IncidentCategory = IncidentCategory.UNKNOWN
    source: str = "manual"


class RemediationActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    action_type: str
    target_resource: str
    description: str
    risk_level: str
    status: ActionStatus
    approved_by: str | None = None
    execution_output: str | None = None
    created_at: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    service_name: str
    severity: IncidentSeverity
    status: IncidentStatus
    category: IncidentCategory
    source: str
    root_cause_summary: str | None = None
    rca_confidence: float | None = None
    rca_details: dict | None = None
    correlated_deployment_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None = None


class AlertmanagerAlert(BaseModel):
    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None


class AlertmanagerWebhookPayload(BaseModel):
    receiver: str = "incident-ai"
    status: str = "firing"
    alerts: list[AlertmanagerAlert] = Field(default_factory=list)


class LogEntryIn(BaseModel):
    service_name: str
    level: str = "INFO"
    message: str
    timestamp: datetime | None = None
    metadata: dict = Field(default_factory=dict)


class LogBatchIn(BaseModel):
    logs: list[LogEntryIn] = Field(default_factory=list, min_length=1)


class MetricPointIn(BaseModel):
    service_name: str
    latency_p95_ms: float = Field(ge=0)
    error_rate: float = Field(ge=0, le=1)
    cpu_pct: float = Field(ge=0, le=100, default=0.0)
    memory_pct: float = Field(ge=0, le=100, default=0.0)
    metadata: dict = Field(default_factory=dict)


class IngestionResponse(BaseModel):
    status: str
    events_processed: int
    anomalies_detected: int
    incidents_created: list[uuid.UUID] = Field(default_factory=list)


class DeploymentWebhookIn(BaseModel):
    service_name: str
    environment: str = "production"
    commit_sha: str
    image_tag: str = "latest"
    workflow_run_id: str | None = None
    ci_status: str = "success"
    author: str = "unknown"
    commit_message: str = ""
    changed_files: list[str] = Field(default_factory=list)


class DeploymentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    service_name: str
    environment: str
    commit_sha: str
    image_tag: str
    ci_status: str
    author: str
    commit_message: str
    changed_files: list
    deployed_at: datetime


class TrivyScanIn(BaseModel):
    service_name: str
    report: dict = Field(default_factory=dict)


class SecurityThreatCheckIn(BaseModel):
    service_name: str
    tech_stack: list[str] = Field(default_factory=list, min_length=1)
    requirements: list[str] = Field(default_factory=list)
    sample_logs: list[str] = Field(default_factory=list)
    sync_live_feeds: bool = False
    top_k: int = Field(default=6, ge=1, le=20)
