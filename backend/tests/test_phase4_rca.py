import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.context import k8s_monitor
from app.core.database import Base, get_db
from app.main import app
from app.services.k8s import PodHealth, ServiceK8sHealth


@pytest.mark.asyncio
async def test_langgraph_rca_end_to_end():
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
                PodHealth(name="orders-1", phase="Running", ready=True, restarts=0),
                PodHealth(
                    name="orders-2",
                    phase="CrashLoopBackOff",
                    ready=False,
                    restarts=5,
                    reason="OOMKilled",
                ),
            ],
            warning_events=["OOMKilled on container orders-service"],
        )
    )

    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Record a recent deployment
            await client.post(
                "/api/v1/webhooks/deployments",
                json={
                    "service_name": "orders-service",
                    "commit_sha": "deadbeef12",
                    "image_tag": "orders:v3.0.0",
                    "ci_status": "success",
                    "author": "bob",
                    "commit_message": "Enable in-memory order cache",
                    "changed_files": ["target-app/config.py"],
                },
            )

            # 2. Trigger incident via log anomaly
            log_resp = await client.post(
                "/api/v1/webhooks/logs",
                json={
                    "logs": [
                        {
                            "service_name": "orders-service",
                            "level": "FATAL",
                            "message": "OOMKilled: memory limit exceeded in cache",
                        }
                    ]
                },
            )
            incident_id = log_resp.json()["incidents_created"][0]

            # 3. Run LangGraph RCA
            rca_resp = await client.post(f"/api/v1/incidents/{incident_id}/analyze")
            assert rca_resp.status_code == 200
            rca = rca_resp.json()
            assert rca["status"] == "awaiting_approval"
            assert rca["rca_confidence"] >= 0.8
            assert "OOMKilled" in rca["root_cause_summary"] or "memory" in rca["root_cause_summary"].lower()
            assert len(rca["rca_details"]["reasoning_trace"]) >= 4
            assert len(rca["proposed_actions"]) >= 2

            action_types = {a["action_type"] for a in rca["proposed_actions"]}
            assert "k8s_rollback" in action_types
            assert "restart_pod" in action_types

            # 4. Verify actions endpoint returns pending actions
            act_resp = await client.get(f"/api/v1/incidents/{incident_id}/actions")
            assert act_resp.status_code == 200
            assert all(a["status"] == "pending" for a in act_resp.json())
    finally:
        app.dependency_overrides.clear()
        k8s_monitor._simulated_overrides.clear()
        await engine.dispose()
