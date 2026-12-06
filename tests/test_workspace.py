import pytest

from fastapi.testclient import TestClient

from voicesentinel.api import create_app
from voicesentinel.synthetic import generate_calls


@pytest.fixture
def client(tmp_path):
    with TestClient(
        create_app(database=tmp_path / "workspace.sqlite3")
    ) as client:
        yield client


def dataset():
    return {
        "events": [
            event.model_dump()
            for call in generate_calls(12, seed=834)
            for event in call.events
        ]
    }


def test_active_policy(client):
    response = client.get("/policy")

    assert response.status_code == 200
    assert response.json()["allowed_currencies"] == ["INR"]
    assert response.json()["semantic_review_threshold"] == 0.4


def test_bulk_audit(client):
    response = client.post(
        "/audit/batch", json=dataset()
    )

    assert response.status_code == 200

    result = response.json()

    assert result["calls"] == 12
    assert result["completed"] == 12
    assert result["counts"] == {
        "PASS": 3,
        "REVIEW": 2,
        "VIOLATION": 7,
    }


def test_bulk_replay(client):
    payload = dataset()

    first = client.post("/audit/batch", json=payload)
    second = client.post("/audit/batch", json=payload)

    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert client.get("/summary").json()["total"] == 12


def test_invalid_event_prevents_writes(client):
    payload = dataset()
    payload["events"].append({"invalid": True})

    response = client.post("/audit/batch", json=payload)

    assert response.status_code == 422
    assert client.get("/summary").json()["total"] == 0


def test_bulk_conflict(client):
    payload = dataset()

    assert client.post(
        "/audit/batch", json=payload
    ).status_code == 200

    payload["events"][0]["timestamp_ms"] += 1

    response = client.post("/audit/batch", json=payload)

    assert response.status_code == 200
    assert len(response.json()["conflicts"]) == 1
    assert response.json()["completed"] == 11


def test_empty_batch(client):
    response = client.post(
        "/audit/batch", json={"events": []}
    )

    assert response.status_code == 422


def test_benchmark_stress_report(client):
    response = client.get("/benchmarks")

    assert response.status_code == 200
    assert response.json()["stress"]["examples"] == 24


def test_workspace_interface(client):
    response = client.get("/")

    assert response.status_code == 200
    assert 'id="view-workspace"' in response.text
