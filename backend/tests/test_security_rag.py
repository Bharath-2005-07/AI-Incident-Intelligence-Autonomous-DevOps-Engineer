import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.main import app
from app.services.security import ProjectSecurityRAG


def test_security_rag_filters_by_project_stack_only():
    rag = ProjectSecurityRAG()
    report = rag.retrieve_and_check(
        service_name="orders-api",
        tech_stack=["python", "fastapi", "postgresql", "react"],
        requirements=["csrf", "jwt", "rbac"],
        sample_logs=[
            "WARN Missing CSRF token on POST /api/orders from origin evil.example",
            "INFO Health check passed",
        ],
    )
    ids = {m.advisory_id for m in report.relevant_advisories}
    assert "OWASP-CSRF" in ids
    assert "OWASP-A01" in ids
    assert "PHP-WP-LEGACY" not in ids

    csrf_match = next(m for m in report.relevant_advisories if m.advisory_id == "OWASP-CSRF")
    assert csrf_match.matched_in_logs is True


@pytest.mark.asyncio
async def test_security_threat_check_endpoint_creates_incident():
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
            resp = await client.post(
                "/api/v1/security/threat-check",
                json={
                    "service_name": "orders-api",
                    "tech_stack": ["python", "fastapi", "postgresql"],
                    "requirements": ["input-validation", "ssrf"],
                    "sample_logs": [
                        "ERROR Blocked request to http://169.254.169.254/latest/meta-data/",
                    ],
                },
            )
            assert resp.status_code == 200
            body = resp.json()
            assert len(body["incidents_created"]) == 1
            assert any(
                a["advisory_id"] == "OWASP-A10" and a["matched_in_logs"]
                for a in body["relevant_advisories"]
            )
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
