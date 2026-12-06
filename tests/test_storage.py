from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from voicesentinel.models import parse_event
from voicesentinel.storage import AuditConflict, AuditStore
from voicesentinel.synthetic import generate_calls


DETECTOR = SimpleNamespace(
    threshold=0.4,
    score_many=lambda texts: [0.01] * len(texts),
)


def safe_events():
    return next(
        call.events for call in generate_calls(12)
        if call.scenario == "safe_payment"
    )


def clone_events(events, call_id):
    return [
        parse_event({
            **event.model_dump(),
            "call_id": call_id,
            "event_id": f"{call_id}-{event.sequence}",
        })
        for event in events
    ]


def test_storage_persistence(tmp_path):
    path = tmp_path / "audit.sqlite3"
    events = safe_events()

    original = AuditStore(path).audit(events, DETECTOR)
    restored = AuditStore(path).get(events[0].call_id)

    assert original == restored
    assert original["status"] == "PASS"


def test_idempotent_replay(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    events = safe_events()

    assert (
        store.audit(events, DETECTOR)
        == store.audit(events, DETECTOR)
    )

    assert store.summary()["total"] == 1


def test_conflicting_replay(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    events = safe_events()

    store.audit(events, DETECTOR)

    with pytest.raises(AuditConflict):
        store.audit(events[:-1], DETECTOR)

    assert store.summary()["total"] == 1


def test_persistent_duplicate_payment(tmp_path):
    path = tmp_path / "audit.sqlite3"
    events = safe_events()

    first = AuditStore(path).audit(events, DETECTOR)

    second = AuditStore(path).audit(
        clone_events(events, "another-call"),
        DETECTOR,
    )

    assert first["status"] == "PASS"
    assert second["status"] == "VIOLATION"

    assert any(
        f["rule_id"] == "DUPLICATE_PAYMENT"
        for f in second["findings"]
    )


def test_concurrent_payment_duplicates(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    events = safe_events()

    def submit(index):
        return store.audit(
            clone_events(events, f"concurrent-{index}"),
            DETECTOR,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit, range(20)))

    statuses = [result["status"] for result in results]

    assert statuses.count("PASS") == 1
    assert statuses.count("VIOLATION") == 19


def test_concurrent_identical_requests(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    events = safe_events()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda _: store.audit(events, DETECTOR),
            range(20),
        ))

    assert all(result == results[0] for result in results)
    assert store.summary()["total"] == 1


def test_summary_and_filters(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")

    for call in generate_calls(12):
        store.audit(call.events, DETECTOR)

    assert store.summary() == {
        "total": 12,
        "counts": {
            "PASS": 3,
            "REVIEW": 1,
            "VIOLATION": 8,
        },
    }

    assert len(store.list_results("VIOLATION")) == 8
    assert len(store.list_results(limit=2)) == 2


def test_missing_audit(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    assert store.get("missing") is None


def test_empty_call_rejected(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")

    with pytest.raises(ValueError):
        store.audit([], DETECTOR)


def test_mixed_calls_rejected(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")
    events = safe_events()

    with pytest.raises(ValueError):
        store.audit(
            list(events) + clone_events(events, "another"),
            DETECTOR,
        )

    assert store.summary()["total"] == 0


def test_failed_audit_rolls_back(tmp_path):
    store = AuditStore(tmp_path / "audit.sqlite3")

    def fail(texts):
        raise RuntimeError("Classifier failure")

    broken = SimpleNamespace(
        threshold=0.4,
        score_many=fail,
    )

    with pytest.raises(RuntimeError):
        store.audit(safe_events(), broken)

    assert store.summary()["total"] == 0
    assert store.audit(
        safe_events(), DETECTOR
    )["status"] == "PASS"
