from fastapi.testclient import TestClient

from app.main import app


def test_liveness_probe():
    client = TestClient(app)
    resp = client.get("/health/live")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
