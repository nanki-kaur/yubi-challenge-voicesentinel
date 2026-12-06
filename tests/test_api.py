import pytest

from fastapi.testclient import TestClient

from voicesentinel.api import create_app
from voicesentinel.synthetic import generate_calls


@pytest.fixture
def client(tmp_path):
    app = create_app(
        database=tmp_path / "api.sqlite3"
    )

    with TestClient(app) as client:
        yield client


def sample_payload():
    call = next(
        c for c in generate_calls(12)
        if c.scenario == "safe_payment"
    )

    return {
        "events": [
            event.model_dump()
            for event in call.events
        ]
    }


def test_health(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_submit_and_retrieve(client):
    response = client.post(
        "/audit",
        json=sample_payload(),
    )

    assert response.status_code == 200

    result = response.json()
    stored = client.get(
        f"/audits/{result['call_id']}"
    )

    assert stored.json() == result


def test_api_idempotency(client):
    payload = sample_payload()

    first = client.post("/audit", json=payload)
    second = client.post("/audit", json=payload)

    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert client.get("/summary").json()["total"] == 1


def test_conflicting_request(client):
    payload = sample_payload()

    client.post("/audit", json=payload)
    payload["events"].pop()

    response = client.post("/audit", json=payload)

    assert response.status_code == 409


@pytest.mark.parametrize("payload", [
    {},
    {"events": []},
    {"events": [{}]},
    {"events": "invalid"},
])
def test_invalid_input(client, payload):
    response = client.post("/audit", json=payload)
    assert response.status_code == 422


def test_missing_record(client):
    assert client.get("/audits/missing").status_code == 404


def test_listing(client):
    response = client.post(
        "/audit",
        json=sample_payload(),
    )

    assert response.status_code == 200
    assert len(client.get("/audits").json()) == 1


def test_invalid_pagination(client):
    assert client.get("/audits?limit=0").status_code == 422
    assert client.get("/audits?offset=-1").status_code == 422
