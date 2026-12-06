from itertools import zip_longest
from types import SimpleNamespace

import pytest

from voicesentinel.batch import read_calls, run_batch
from voicesentinel.invariants import Policy
from voicesentinel.storage import AuditStore
from voicesentinel.synthetic import generate_calls


DETECTOR = SimpleNamespace(
    threshold=0.4,
    score_many=lambda texts: [0.01] * len(texts),
)


def write_events(path, events):
    path.write_text(
        "".join(
            event.model_dump_json() + "\n"
            for event in events
        )
    )


def test_interleaved_conversations(tmp_path):
    calls = list(generate_calls(120, seed=9876))

    events = [
        event
        for row in zip_longest(
            *(call.events for call in calls)
        )
        for event in row
        if event is not None
    ]

    path = tmp_path / "events.jsonl"
    database = tmp_path / "audits.sqlite3"

    write_events(path, events)

    result = run_batch(
        path, database, DETECTOR, Policy()
    )

    assert result["calls"] == 120
    assert result["counts"] == {
        "PASS": 30,
        "REVIEW": 20,
        "VIOLATION": 70,
    }


def test_malformed_dataset_rejected(tmp_path):
    path = tmp_path / "events.jsonl"
    database = tmp_path / "audits.sqlite3"

    call = next(generate_calls(1))
    write_events(path, call.events)

    with path.open("a") as file:
        file.write('{"invalid": true}\n')

    with pytest.raises(ValueError, match="Invalid event"):
        run_batch(
            path, database, DETECTOR, Policy()
        )

    assert not database.exists()


def test_empty_dataset(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("")

    with pytest.raises(ValueError):
        read_calls(path)


def test_dataset_limit(tmp_path):
    path = tmp_path / "events.jsonl"

    write_events(
        path, next(generate_calls(1)).events
    )

    with pytest.raises(ValueError, match="limit"):
        read_calls(path, max_events=1)


def test_batch_replay(tmp_path):
    path = tmp_path / "events.jsonl"
    database = tmp_path / "audits.sqlite3"

    write_events(path, [
        event
        for call in generate_calls(12)
        for event in call.events
    ])

    first = run_batch(
        path, database, DETECTOR, Policy()
    )

    second = run_batch(
        path, database, DETECTOR, Policy()
    )

    assert first == second
    assert AuditStore(database).summary()["total"] == 12
