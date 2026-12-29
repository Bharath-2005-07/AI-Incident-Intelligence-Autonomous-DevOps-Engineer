from datetime import UTC, datetime

from app.models.incident import Incident, RemediationAction, TelemetryEvent


class PostmortemGenerator:
    """Generates structured, blameless Markdown post-incident reports."""

    @staticmethod
    def generate_markdown(
        incident: Incident,
        events: list[TelemetryEvent],
        actions: list[RemediationAction],
    ) -> str:
        rca_details = incident.rca_details or {}
        evidence = rca_details.get("evidence", [])
        trace = rca_details.get("reasoning_trace", [])
        dep_ctx = rca_details.get("deployment_context") or {}

        created_str = incident.created_at.isoformat() if incident.created_at else "N/A"
        resolved_str = (
            incident.resolved_at.isoformat()
            if incident.resolved_at
            else datetime.now(UTC).isoformat()
        )
        confidence_pct = (
            f"{incident.rca_confidence * 100:.0f}%"
            if incident.rca_confidence is not None
            else "N/A"
        )

        lines: list[str] = [
            f"# Post-Incident Report: {incident.title}",
            "",
            "## 1. Executive Summary",
            f"- **Incident ID**: `{incident.id}`",
            f"- **Service**: `{incident.service_name}`",
            f"- **Severity**: `{incident.severity.value}` | **Category**: `{incident.category.value}`",
            f"- **Status**: `{incident.status.value}`",
            f"- **Detected At**: `{created_str}`",
            f"- **Resolved At**: `{resolved_str}`",
            f"- **RCA Confidence**: `{confidence_pct}`",
            "",
            "## 2. Root Cause Analysis",
            incident.root_cause_summary or incident.description or "No root cause summary recorded.",
            "",
        ]

        if evidence:
            lines.append("### Supporting Evidence")
            for item in evidence:
                lines.append(f"- {item}")
            lines.append("")

        if dep_ctx.get("correlated"):
            lines.extend(
                [
                    "### Correlated Deployment",
                    f"- **Commit SHA**: `{dep_ctx.get('commit_sha')}`",
                    f"- **Commit Message**: {dep_ctx.get('commit_message', 'N/A')}",
                    f"- **Correlation Reasons**: {', '.join(dep_ctx.get('reasons', []))}",
                    "",
                ]
            )

        if trace:
            lines.append("### AI Agent Reasoning Trace")
            for idx, step in enumerate(trace, start=1):
                lines.append(f"{idx}. {step}")
            lines.append("")

        lines.append("## 3. Telemetry Timeline")
        if events:
            for ev in events[:10]:
                ts = ev.created_at.isoformat() if ev.created_at else "N/A"
                lines.append(f"- `{ts}` **[{ev.event_type}]** {ev.raw_message[:180]}")
        else:
            lines.append("- No telemetry events attached.")
        lines.append("")

        lines.append("## 4. Remediation Actions & Approvals")
        if actions:
            for act in actions:
                approver = act.approved_by or "pending"
                out = act.execution_output or "Not executed"
                lines.append(
                    f"- **`{act.action_type}`** on `{act.target_resource}` "
                    f"(status=`{act.status.value}`, approved_by=`{approver}`): {out}"
                )
        else:
            lines.append("- No remediation actions recorded.")
        lines.append("")

        lines.extend(
            [
                "## 5. Preventive Action Items",
                "- Add regression test & pre-deploy Canary/SLO gate for the failing code path.",
                "- Review resource limits, alerts, and OWASP/Trivy security checks in CI/CD.",
            ]
        )
        return "\n".join(lines)
