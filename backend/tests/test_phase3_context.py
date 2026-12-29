import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.context import k8s_monitor
from app.core.database import Base, get_db
from app.main import app
from app.services.k8s import PodHealth, ServiceK8sHealth
from app.services.security import SecurityDetector


def test_trivy_report_parser_and_log_threat_scan():
    sample_trivy = {
        "Results": [
            {
                "Target": "orders-service:1.2.0",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9999",
                        "PkgName": "openssl",
                        "InstalledVersion": "1.1.1",
                        "FixedVersion": "3.0.14",
                        "Severity": "CRITICAL",
                        "Title": "Remote code execution in OpenSSL",
                    },
                    {
                        "VulnerabilityID": "CVE-2024-0001",
                        "PkgName": "curl",
                        "InstalledVersion": "8.0.0",
                        "Severity": "LOW",
                    },
                ],
            }
        ]
    }
    findings = SecurityDetector.parse_trivy_report(sample_trivy)
    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"
    assert "CVE-2024-9999" in findings[0].title

    threats = SecurityDetector.scan_log_message("GET /users?id=1 UNION SELECT * FROM users")
    assert len(threats) == 1
    assert threats[0].title == "SQL Injection attempt"


@pytest.mark.asyncio
async def test_deployment_correlation_and_k8s_context():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    k8s_monitor.set_simulated_health(
        ServiceK8sHealth(
            service_name="orders-service",
            namespace="default",
            cluster_mode="simulated",
            healthy=False,
            desired_replicas=2,
            ready_replicas=1,
            pods=[
                PodHealth(name="orders-service-abc", phase="Running", ready=True, restarts=0),
                PodHealth(
                    name="orders-service-def",
                    phase="CrashLoopBackOff",
                    ready=False,
                    restarts=6,
                    reason="OOMKilled",
                ),
            ],
            warning_events=["BackOff: Back-off restarting failed container"],
        )
    )

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Record a recent deployment with risky config change
            dep_resp = await client.post(
                "/api/v1/webhooks/deployments",
                json={
                    "service_name": "orders-service",
                    "commit_sha": "a1b2c3d4",
                    "image_tag": "orders:v2.4.1",
                    "ci_status": "failure",
                    "author": "dev-alice",
                    "commit_message": "Update DB pool config",
                    "changed_files": ["backend/app/core/config.py"],
                },
            )
            assert dep_resp.status_code == 200

            # 2. Trigger an incident via log webhook
            log_resp = await client.post(
                "/api/v1/webhooks/logs",
                json={
                    "logs": [
                        {
                            "service_name": "orders-service",
                            "level": "FATAL",
                            "message": "OOMKilled: container exceeded 512Mi memory limit",
                        }
                    ]
                },
            )
            assert log_resp.status_code == 200
            incident_id = log_resp.json()["incidents_created"][0]

            # 3. Correlate incident with deployment & K8s health
            corr_resp = await client.post(f"/api/v1/incidents/{incident_id}/correlate")
            assert corr_resp.status_code == 200
            body = corr_resp.json()
            assert body["deployment_correlation"]["correlated"] is True
            assert body["deployment_correlation"]["commit_sha"] == "a1b2c3d4"
            assert body["deployment_correlation"]["confidence"] >= 0.7
            assert body["kubernetes"]["healthy"] is False
            assert body["kubernetes"]["pods"][1]["reason"] == "OOMKilled"

            # 4. Ingest Trivy CVE scan
            trivy_resp = await client.post(
                "/api/v1/webhooks/security/trivy",
                json={
                    "service_name": "orders-service",
                    "report": {
                        "Results": [
                            {
                                "Target": "orders:v2.4.1",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2025-1111",
                                        "PkgName": "libssl",
                                        "InstalledVersion": "1.1.0",
                                        "FixedVersion": "3.1.0",
                                        "Severity": "CRITICAL",
                                    }
                                ],
                            }
                        ]
                    },
                },
            )
            assert trivy_resp.status_code == 200
            assert trivy_resp.json()["anomalies_detected"] == 1

            # 5. Check unified service context endpoint
            ctx_resp = await client.get("/api/v1/context/service/orders-service")
            assert ctx_resp.status_code == 200
            ctx = ctx_resp.json()
            assert len(ctx["recent_deployments"]) == 1
            assert len(ctx["security_findings"]) == 1
    finally:
        app.dependency_overrides.clear()
        k8s_monitor._simulated_overrides.clear()
        await engine.dispose()
