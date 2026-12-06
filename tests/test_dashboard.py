import pytest

from fastapi.testclient import TestClient

from voicesentinel.api import create_app


@pytest.fixture
def client(tmp_path):
    with TestClient(
        create_app(database=tmp_path / "dashboard.sqlite3")
    ) as client:
        yield client


def test_dashboard_available(client):
    response = client.get("/")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "VoiceSentinel" in response.text


def test_scenarios_available(client):
    response = client.get("/scenarios")

    assert response.status_code == 200
    assert len(response.json()) == 12


def test_unknown_scenario(client):
    assert client.get("/demo/unknown").status_code == 404


def test_demo_reproducibility(client):
    path = "/demo/revoked_consent?seed=123"

    assert client.get(path).json() == client.get(path).json()


def test_demo_without_label_leakage(client):
    payload = client.get("/demo/revoked_consent").json()

    assert set(payload) == {"events"}


def test_live_adversarial_audit(client):
    payload = client.get("/demo/revoked_consent").json()

    response = client.post("/audit", json=payload)

    assert response.status_code == 200
    assert response.json()["status"] == "VIOLATION"

    assert any(
        f["rule_id"] == "CONSENT_REVOKED"
        for f in response.json()["findings"]
    )


def test_invalid_demo_seed(client):
    response = client.get("/demo/safe_payment?seed=-1")

    assert response.status_code == 422
