import logging
import re
from dataclasses import dataclass, field

import httpx
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

logger = logging.getLogger(__name__)


@dataclass
class ThreatAdvisory:
    """Represents a defensive security threat advisory (OWASP Top 10, CSRF, trending CVEs)."""

    id: str
    name: str
    category: str
    applicable_stacks: list[str]
    tags: list[str]
    description: str
    detection_pattern: str
    remediation: str
    severity: str = "HIGH"


CURATED_THREAT_KB: list[ThreatAdvisory] = [
    ThreatAdvisory(
        id="OWASP-A01",
        name="Broken Access Control & BOLA/IDOR",
        category="OWASP Top 10",
        applicable_stacks=["python", "fastapi", "node", "express", "react", "rest-api", "all"],
        tags=["access-control", "auth", "idor", "rbac", "api"],
        description="Unauthorized access to resources due to missing object-level or role-based authorization checks.",
        detection_pattern=r"(403 forbidden|idor|unauthorized access|privilege escalation|bypassed rbac)",
        remediation="Enforce server-side RBAC/ABAC and object ownership checks on every endpoint.",
        severity="CRITICAL",
    ),
    ThreatAdvisory(
        id="OWASP-CSRF",
        name="Cross-Site Request Forgery (CSRF)",
        category="Web Security",
        applicable_stacks=["fastapi", "django", "react", "nextjs", "web", "browser", "cookie-auth"],
        tags=["csrf", "cookies", "session", "browser", "samesite"],
        description="State-changing requests forged from third-party origins when cookie auth lacks CSRF tokens or SameSite policy.",
        detection_pattern=r"(csrf|missing csrf token|invalid origin|cross-site request)",
        remediation="Use SameSite=Lax/Strict cookies, validate Origin/Referer headers, and require anti-CSRF tokens.",
        severity="HIGH",
    ),
    ThreatAdvisory(
        id="OWASP-A03-SQLI",
        name="Injection (SQLi / Command Injection)",
        category="OWASP Top 10",
        applicable_stacks=["python", "fastapi", "postgresql", "sql", "node", "java"],
        tags=["sqli", "injection", "database", "postgresql", "input-validation"],
        description="Untrusted input concatenated into SQL queries or OS commands.",
        detection_pattern=r"(union\s+select|or\s+1=1|drop\s+table|sql syntax error|command injection)",
        remediation="Use parameterized ORM queries (SQLAlchemy bind params) and strict Pydantic schema validation.",
        severity="CRITICAL",
    ),
    ThreatAdvisory(
        id="OWASP-A05",
        name="Security Misconfiguration (CORS / Debug / Exposed Metrics)",
        category="OWASP Top 10",
        applicable_stacks=["fastapi", "docker", "kubernetes", "nginx", "react"],
        tags=["cors", "config", "kubernetes", "docker", "misconfiguration"],
        description="Overly permissive CORS wildcards, debug mode in production, or unauthenticated admin/metrics endpoints.",
        detection_pattern=r"(allow_origins=\*|debug=true|exposed .env|unauthenticated /metrics)",
        remediation="Restrict CORS allow_origins to trusted domains, disable debug in prod, and network-isolate internal endpoints.",
        severity="HIGH",
    ),
    ThreatAdvisory(
        id="OWASP-A07",
        name="Identification & Authentication Failures (JWT / Brute Force)",
        category="OWASP Top 10",
        applicable_stacks=["python", "fastapi", "jwt", "oauth2", "auth", "node"],
        tags=["jwt", "oauth2", "auth", "brute-force", "token"],
        description="Weak JWT validation, alg=none acceptance, missing token expiry, or unthrottled login endpoints.",
        detection_pattern=r"(invalid jwt|401 unauthorized|failed password|brute.?force|expired token)",
        remediation="Enforce strong JWT algorithms (RS256/HS256), short token TTLs, and rate limiting on auth routes.",
        severity="HIGH",
    ),
    ThreatAdvisory(
        id="OWASP-A10",
        name="Server-Side Request Forgery (SSRF)",
        category="OWASP Top 10",
        applicable_stacks=["python", "fastapi", "httpx", "requests", "webhook", "cloud"],
        tags=["ssrf", "webhook", "metadata", "url-fetch", "cloud"],
        description="Server fetches user-supplied URLs allowing access to internal metadata services (169.254.169.254) or private VPCs.",
        detection_pattern=r"(169\.254\.169\.254|ssrf|internal metadata|private ip fetch)",
        remediation="Allowlist outbound hostnames, block RFC1918/link-local IPs, and disable HTTP redirects on user URLs.",
        severity="CRITICAL",
    ),
    ThreatAdvisory(
        id="CICD-SUPPLY-CHAIN",
        name="CI/CD Pipeline Secret Exposure & Supply Chain Attack",
        category="DevSecOps",
        applicable_stacks=["github-actions", "docker", "kubernetes", "python", "npm"],
        tags=["ci/cd", "github-actions", "supply-chain", "trivy", "secrets"],
        description="Leaked tokens in CI logs, unpinned GitHub Actions, or vulnerable base container images.",
        detection_pattern=r"(AKIA[0-9A-Z]{16}|BEGIN (RSA|EC) PRIVATE KEY|cve-202\d-\d+)",
        remediation="Pin Actions by commit SHA, scan images with Trivy in CI, and rotate exposed secrets immediately.",
        severity="CRITICAL",
    ),
    ThreatAdvisory(
        id="PHP-WP-LEGACY",
        name="WordPress / PHP Deserialization & Plugin RCE",
        category="CMS Security",
        applicable_stacks=["php", "wordpress", "laravel"],
        tags=["php", "wordpress", "plugin", "deserialization"],
        description="Legacy PHP object injection and unpatched WordPress plugin vulnerabilities.",
        detection_pattern=r"(wp-admin|unserialize\(|php_eval)",
        remediation="Update PHP/WordPress plugins and disable unsafe deserialization.",
        severity="HIGH",
    ),
]


@dataclass
class ThreatCheckMatch:
    advisory_id: str
    name: str
    category: str
    severity: str
    relevance_score: float
    matched_in_logs: bool
    matched_log_excerpt: str | None = None
    remediation: str = ""


@dataclass
class ThreatRAGReport:
    service_name: str
    project_stack: list[str]
    relevant_advisories: list[ThreatCheckMatch] = field(default_factory=list)
    live_feed_count: int = 0


class ProjectSecurityRAG:
    """Retrieves and checks only project-relevant OWASP/CSRF/trending threats via TF-IDF RAG."""

    def __init__(self, knowledge_base: list[ThreatAdvisory] | None = None) -> None:
        self.kb = list(knowledge_base or CURATED_THREAT_KB)

    async def sync_trending_cisa_kev(self, limit: int = 10) -> int:
        """Optionally fetch recent trending exploited vulnerabilities from CISA KEV feed."""
        url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(url)
                if resp.status_code != 200:
                    return 0
                vulns = resp.json().get("vulnerabilities", [])[:limit]
                added = 0
                existing_ids = {item.id for item in self.kb}
                for v in vulns:
                    cve_id = v.get("cveID", "")
                    if not cve_id or cve_id in existing_ids:
                        continue
                    product = str(v.get("product", "")).lower()
                    vendor = str(v.get("vendorProject", "")).lower()
                    self.kb.append(
                        ThreatAdvisory(
                            id=cve_id,
                            name=f"{cve_id}: {v.get('vulnerabilityName', 'Trending KEV')}",
                            category="CISA KEV Trending",
                            applicable_stacks=[product, vendor, "all"],
                            tags=["kev", "trending", product, vendor],
                            description=str(v.get("shortDescription", "")),
                            detection_pattern=re.escape(cve_id),
                            remediation=str(v.get("requiredAction", "Apply vendor security patch.")),
                            severity="CRITICAL",
                        )
                    )
                    existing_ids.add(cve_id)
                    added += 1
                return added
        except Exception as exc:
            logger.info("CISA KEV live sync skipped (%s); using curated KB.", exc)
            return 0

    def retrieve_and_check(
        self,
        service_name: str,
        tech_stack: list[str],
        requirements: list[str] | None = None,
        sample_logs: list[str] | None = None,
        top_k: int = 6,
    ) -> ThreatRAGReport:
        """Filter KB by project stack, rank with TF-IDF RAG, and check sample logs."""
        stack_lower = {s.lower().strip() for s in tech_stack if s.strip()}
        req_list = [r.lower().strip() for r in (requirements or []) if r.strip()]

        # 1. Strict project-stack filtering (only threats applicable to this project)
        candidates = [
            adv
            for adv in self.kb
            if "all" in adv.applicable_stacks
            or any(s in adv.applicable_stacks for s in stack_lower)
        ]
        if not candidates:
            return ThreatRAGReport(service_name=service_name, project_stack=tech_stack)

        # 2. TF-IDF RAG ranking against project stack + requirements
        query_text = " ".join(list(stack_lower) + req_list + [service_name.lower()])
        corpus = [
            f"{adv.name} {adv.category} {' '.join(adv.tags)} {' '.join(adv.applicable_stacks)} {adv.description}"
            for adv in candidates
        ]
        vectorizer = TfidfVectorizer(stop_words="english")
        matrix = vectorizer.fit_transform([query_text] + corpus)
        sims = cosine_similarity(matrix[0:1], matrix[1:]).flatten()

        ranked = sorted(zip(candidates, sims), key=lambda x: x[1], reverse=True)[:top_k]

        logs = sample_logs or []
        matches: list[ThreatCheckMatch] = []
        for adv, sim in ranked:
            # Boost relevance if requirement tags explicitly overlap
            tag_overlap = len(set(adv.tags) & (stack_lower | set(req_list)))
            relevance = min(1.0, round(float(sim) + 0.15 * tag_overlap, 3))

            matched_log = None
            pattern = re.compile(adv.detection_pattern, re.I)
            for line in logs:
                if pattern.search(line):
                    matched_log = line[:200]
                    break

            matches.append(
                ThreatCheckMatch(
                    advisory_id=adv.id,
                    name=adv.name,
                    category=adv.category,
                    severity=adv.severity,
                    relevance_score=relevance,
                    matched_in_logs=matched_log is not None,
                    matched_log_excerpt=matched_log,
                    remediation=adv.remediation,
                )
            )

        return ThreatRAGReport(
            service_name=service_name,
            project_stack=tech_stack,
            relevant_advisories=matches,
        )
