from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.incident import DeploymentRecord, Incident

RISKY_FILE_PATTERNS = (
    "dockerfile",
    "requirements",
    "pyproject.toml",
    "alembic",
    "migration",
    "config",
    ".env",
    "k8s",
    "helm",
    "deployment",
    "database",
)


@dataclass
class CorrelationResult:
    """Result of correlating an incident against recent CI/CD deployments."""

    correlated: bool
    deployment: DeploymentRecord | None
    confidence: float
    reasons: list[str]


class DeploymentCorrelator:
    """Correlates incidents with recent deployments, CI failures, and risky file diffs."""

    def __init__(self, lookback_minutes: int = 60) -> None:
        self.lookback_minutes = lookback_minutes

    async def correlate_incident(
        self, db: AsyncSession, incident: Incident
    ) -> CorrelationResult:
        """Find the most likely deployment responsible for an incident."""
        ref_time = incident.created_at or datetime.now(UTC)
        if ref_time.tzinfo is None:
            ref_time = ref_time.replace(tzinfo=UTC)
        window_start = ref_time - timedelta(minutes=self.lookback_minutes)

        stmt = (
            select(DeploymentRecord)
            .where(DeploymentRecord.service_name == incident.service_name)
            .order_by(DeploymentRecord.deployed_at.desc())
            .limit(10)
        )
        result = await db.execute(stmt)
        deployments = list(result.scalars().all())

        best_deploy: DeploymentRecord | None = None
        best_score = 0.0
        best_reasons: list[str] = []

        for dep in deployments:
            dep_time = dep.deployed_at
            if dep_time.tzinfo is None:
                dep_time = dep_time.replace(tzinfo=UTC)
            if dep_time < window_start or dep_time > ref_time + timedelta(minutes=5):
                continue

            score = 0.35
            reasons: list[str] = []

            minutes_ago = max(0.0, (ref_time - dep_time).total_seconds() / 60.0)
            if minutes_ago <= 15:
                score += 0.30
                reasons.append(f"deployed {minutes_ago:.1f}m before incident")
            else:
                score += 0.15
                reasons.append(f"deployed {minutes_ago:.1f}m before incident")

            if dep.ci_status.lower() in ("failure", "failed", "cancelled"):
                score += 0.25
                reasons.append(f"CI status was '{dep.ci_status}'")

            risky_files = [
                f for f in (dep.changed_files or [])
                if any(pat in str(f).lower() for pat in RISKY_FILE_PATTERNS)
            ]
            if risky_files:
                score += 0.15
                reasons.append(f"modified high-risk files: {', '.join(risky_files[:3])}")

            score = min(1.0, round(score, 3))
            if score > best_score:
                best_score = score
                best_deploy = dep
                best_reasons = reasons

        if best_deploy is not None:
            incident.correlated_deployment_id = best_deploy.id
            await db.flush()
            return CorrelationResult(
                correlated=True,
                deployment=best_deploy,
                confidence=best_score,
                reasons=best_reasons,
            )

        return CorrelationResult(
            correlated=False,
            deployment=None,
            confidence=0.0,
            reasons=["no recent deployment within lookback window"],
        )

    async def fetch_workflow_summary(self, workflow_run_id: str) -> dict:
        """Fetch GitHub Actions workflow run metadata if GITHUB_TOKEN & GITHUB_REPO are set."""
        if not settings.github_token or not settings.github_repo:
            return {
                "source": "local",
                "workflow_run_id": workflow_run_id,
                "note": "GITHUB_TOKEN/GITHUB_REPO not configured; using stored webhook metadata.",
            }

        url = f"https://api.github.com/repos/{settings.github_repo}/actions/runs/{workflow_run_id}"
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(url, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "source": "github_api",
                    "workflow_run_id": workflow_run_id,
                    "name": data.get("name"),
                    "status": data.get("status"),
                    "conclusion": data.get("conclusion"),
                    "html_url": data.get("html_url"),
                }
            return {"source": "github_api", "error": f"HTTP {resp.status_code}"}
