import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.main import app


@pytest.mark.asyncio
async def test_hitl_approval_execution_and_postmortem():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    async def override_get_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Create incident via log anomaly
            log_resp = await client.post(
                "/api/v1/webhooks/logs",
                json={
                    "logs": [
                        {
                            "service_name": "payments-api",
                            "level": "CRITICAL",
                            "message": "Database unavailable: connection pool exhausted",
                        }
                    ]
                },
            )
            incident_id = log_resp.json()["incidents_created"][0]

            # 2. Run LangGraph RCA to generate pending actions
            rca_resp = await client.post(f"/api/v1/incidents/{incident_id}/analyze")
            assert rca_resp.status_code == 200
            actions = rca_resp.json()["proposed_actions"]
            assert len(actions) >= 1
            action_id = actions[0]["id"]

            # 3. Check pending approvals list
            pending_resp = await client.get("/api/v1/approvals/pending")
            assert pending_resp.status_code == 200
            assert any(a["id"] == action_id for a in pending_resp.json())

            # 4. Approve and execute action
            app_resp = await client.post(
                f"/api/v1/approvals/{action_id}/approve",
                json={"actor": "bharath-sre", "reason": "Verified DB saturation"},
            )
            assert app_resp.status_code == 200
            app_body = app_resp.json()
            assert app_body["status"] == "executed"
            assert app_body["incident_status"] == "resolved"
            assert "bharath-sre" in app_body["approved_by"]

            # 5. Generate & verify Postmortem Markdown report
            pm_resp = await client.post(f"/api/v1/incidents/{incident_id}/postmortem")
            assert pm_resp.status_code == 200
            md = pm_resp.json()["postmortem_markdown"]
            assert "# Post-Incident Report:" in md
            assert "payments-api" in md
            assert "bharath-sre" in md
            assert "## 4. Remediation Actions & Approvals" in md
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
