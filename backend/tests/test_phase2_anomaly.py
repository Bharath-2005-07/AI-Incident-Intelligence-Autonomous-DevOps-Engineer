import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.database import Base, get_db
from app.main import app
from app.models.incident import IncidentCategory, IncidentSeverity
from app.services.anomaly import (
    IncidentClassifier,
    LogAnomalyDetector,
    MetricAnomalyDetector,
)


def test_log_anomaly_detector_detects_unseen_error():
    detector = LogAnomalyDetector(warmup_logs=5)
    for i in range(6):
        res = detector.score_log("orders-service", "INFO", f"Processed order ord-{i} in 12ms")
        assert not res.is_anomaly

    err = detector.score_log(
        "orders-service",
        "ERROR",
        "FATAL psycopg2.OperationalError: connection pool exhausted on replica-1",
    )
    assert err.is_anomaly
    assert err.score >= 0.65
    assert "unseen log template" in err.reason


def test_metric_anomaly_detector_detects_spike():
    detector = MetricAnomalyDetector(min_samples=10)
    for i in range(15):
        res = detector.evaluate(
            "orders-service",
            latency_p95_ms=45.0 + (i % 3),
            error_rate=0.001,
            cpu_pct=25.0,
            memory_pct=40.0,
        )
        assert not res.is_anomaly

    spike = detector.evaluate(
        "orders-service",
        latency_p95_ms=2400.0,
        error_rate=0.32,
        cpu_pct=95.0,
        memory_pct=93.0,
    )
    assert spike.is_anomaly
    assert spike.score >= 0.8


def test_incident_classifier():
    sev, cat = IncidentClassifier.classify(
        "Pod orders-api OOMKilled due to memory limit", anomaly_score=0.92
    )
    assert sev == IncidentSeverity.P1
    assert cat == IncidentCategory.INFRASTRUCTURE

    sev_sec, cat_sec = IncidentClassifier.classify(
        "Repeated 401 unauthorized token brute force attempt", anomaly_score=0.78
    )
    assert sev_sec == IncidentSeverity.P2
    assert cat_sec == IncidentCategory.SECURITY


@pytest.mark.asyncio
async def test_webhook_logs_and_metrics_create_incidents():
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
            # 1. Normal log batch -> no incident
            r_ok = await client.post(
                "/api/v1/webhooks/logs",
                json={
                    "logs": [
                        {"service_name": "payments", "level": "INFO", "message": "Health check ok"}
                    ]
                },
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["anomalies_detected"] == 0

            # 2. Critical error log -> creates incident
            r_err = await client.post(
                "/api/v1/webhooks/logs",
                json={
                    "logs": [
                        {
                            "service_name": "payments",
                            "level": "CRITICAL",
                            "message": "Database unavailable: connection pool exhausted",
                        }
                    ]
                },
            )
            assert r_err.status_code == 200
            body_err = r_err.json()
            assert body_err["anomalies_detected"] == 1
            assert len(body_err["incidents_created"]) == 1

            # 3. Metric spike -> creates incident
            r_met = await client.post(
                "/api/v1/webhooks/metrics",
                json={
                    "service_name": "payments",
                    "latency_p95_ms": 3100.0,
                    "error_rate": 0.42,
                    "cpu_pct": 88.0,
                    "memory_pct": 75.0,
                },
            )
            assert r_met.status_code == 200
            assert r_met.json()["anomalies_detected"] == 1

            # 4. Verify incidents are listed
            r_list = await client.get("/api/v1/incidents")
            assert r_list.status_code == 200
            assert len(r_list.json()) == 2
    finally:
        app.dependency_overrides.clear()
        await engine.dispose()
