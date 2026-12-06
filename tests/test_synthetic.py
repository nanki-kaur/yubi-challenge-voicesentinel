import json

import pytest

from hypothesis import given, settings, strategies as st

from voicesentinel.engine import audit_batch, audit_call
from voicesentinel.models import parse_event_json
from voicesentinel.synthetic import (
    SCENARIOS,
    generate_calls,
    write_dataset,
)


def verify(call):
    result = audit_call(call.events)

    assert result.status == call.expected_status

    if call.expected_rule:
        assert call.expected_rule in {
            finding.rule_id
            for finding in result.findings
        }


@pytest.mark.parametrize("seed", [42, 123, 999])
def test_all_scenarios(seed):
    calls = list(generate_calls(120, seed))

    assert {call.scenario for call in calls} == set(SCENARIOS)

    for call in calls:
        verify(call)


def test_reproducible_generation():
    assert (
        list(generate_calls(24, 42))
        == list(generate_calls(24, 42))
    )


def test_different_seeds():
    assert (
        list(generate_calls(24, 42))
        != list(generate_calls(24, 43))
    )


def test_unique_call_identifiers():
    calls = list(generate_calls(1000))

    assert len({call.call_id for call in calls}) == 1000


def test_empty_dataset():
    assert list(generate_calls(0)) == []


def test_negative_count():
    with pytest.raises(ValueError):
        list(generate_calls(-1))


def test_batch_verification():
    calls = list(generate_calls(120))

    events = [
        event
        for call in calls
        for event in call.events
    ]

    results = audit_batch(events)

    expected = {
        call.call_id: call.expected_status
        for call in calls
    }

    assert len(results) == len(calls)

    for result in results:
        assert result.status == expected[result.call_id]


def test_dataset_export(tmp_path):
    output = tmp_path / "events.jsonl"
    labels = tmp_path / "labels.jsonl"

    count = write_dataset(24, 42, output, labels)

    events = [
        parse_event_json(line)
        for line in output.read_text().splitlines()
    ]

    expected = {
        row["call_id"]: row["expected_status"]
        for row in map(
            json.loads,
            labels.read_text().splitlines(),
        )
    }

    assert len(events) == count
    assert len(expected) == 24

    for result in audit_batch(events):
        assert result.status == expected[result.call_id]


@settings(max_examples=25, deadline=None)
@given(st.integers(min_value=0, max_value=10**9))
def test_randomized_conversations(seed):

    for call in generate_calls(24, seed):
        verify(call)
