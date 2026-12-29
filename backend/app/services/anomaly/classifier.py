from app.models.incident import IncidentCategory, IncidentSeverity


class IncidentClassifier:
    """Automatically classifies incident severity (P1-P4) and domain category."""

    @staticmethod
    def classify(
        text: str,
        anomaly_score: float = 0.5,
        error_rate: float = 0.0,
    ) -> tuple[IncidentSeverity, IncidentCategory]:
        lower = text.lower()

        # Category classification
        if any(k in lower for k in ("cve", "injection", "xss", "unauthorized", "auth", "token", "403", "401")):
            category = IncidentCategory.SECURITY
        elif any(k in lower for k in ("oomkilled", "crashloopbackoff", "node", "disk", "cpu", "memory", "pod")):
            category = IncidentCategory.INFRASTRUCTURE
        elif any(k in lower for k in ("dns", "network", "connection refused", "timeout", "socket", "tls")):
            category = IncidentCategory.NETWORK
        elif any(k in lower for k in ("deploy", "rollout", "release", "commit", "ci/cd", "image")):
            category = IncidentCategory.DEPLOYMENT
        else:
            category = IncidentCategory.APPLICATION

        # Severity classification
        if (
            anomaly_score >= 0.9
            or error_rate >= 0.25
            or any(k in lower for k in ("fatal", "oomkilled", "database unavailable", "down", "p1"))
        ):
            severity = IncidentSeverity.P1
        elif anomaly_score >= 0.75 or error_rate >= 0.10 or "p2" in lower:
            severity = IncidentSeverity.P2
        elif anomaly_score >= 0.5:
            severity = IncidentSeverity.P3
        else:
            severity = IncidentSeverity.P4

        return severity, category
