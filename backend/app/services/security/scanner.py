import re
from dataclasses import dataclass

THREAT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SQL Injection attempt", re.compile(r"(union\s+select|or\s+1=1|drop\s+table)", re.I)),
    ("Path traversal attempt", re.compile(r"\.\./\.\./|/etc/passwd", re.I)),
    ("Potential secret/token leak", re.compile(r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA|EC) PRIVATE KEY-----)")),
    ("Auth brute-force / unauthorized", re.compile(r"(401 unauthorized|invalid jwt|failed password)", re.I)),
]


@dataclass
class SecurityFinding:
    finding_type: str  # "cve" | "threat_pattern"
    severity: str      # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
    title: str
    description: str
    package_name: str | None = None
    fixed_version: str | None = None


class SecurityDetector:
    """Parses Trivy CVE reports and detects security threat patterns in telemetry."""

    @staticmethod
    def parse_trivy_report(report: dict) -> list[SecurityFinding]:
        """Extract CRITICAL and HIGH vulnerabilities from a Trivy JSON report."""
        findings: list[SecurityFinding] = []
        for result in report.get("Results", []):
            target = result.get("Target", "unknown")
            for vuln in result.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity", "UNKNOWN")).upper()
                if sev not in ("CRITICAL", "HIGH"):
                    continue
                vuln_id = vuln.get("VulnerabilityID", "CVE-UNKNOWN")
                pkg = vuln.get("PkgName", "unknown-pkg")
                installed = vuln.get("InstalledVersion", "?")
                fixed = vuln.get("FixedVersion")
                title = f"{vuln_id} in {pkg} ({sev})"
                desc = (
                    f"Target '{target}': {pkg}=={installed} has {sev} vulnerability {vuln_id}. "
                    f"{vuln.get('Title', '')}"
                ).strip()
                findings.append(
                    SecurityFinding(
                        finding_type="cve",
                        severity=sev,
                        title=title,
                        description=desc,
                        package_name=pkg,
                        fixed_version=fixed,
                    )
                )
        return findings

    @staticmethod
    def scan_log_message(message: str) -> list[SecurityFinding]:
        """Scan a log line for common attack or secret-leak signatures."""
        findings: list[SecurityFinding] = []
        for label, pattern in THREAT_PATTERNS:
            if pattern.search(message):
                findings.append(
                    SecurityFinding(
                        finding_type="threat_pattern",
                        severity="HIGH",
                        title=label,
                        description=f"Detected {label} in log telemetry: {message[:200]}",
                    )
                )
        return findings
