import json

from pathlib import Path
from types import SimpleNamespace

import pytest

from voicesentinel.models import parse_event
from voicesentinel.semantic import (
    SemanticDetector,
    audit_with_semantics,
)
from voicesentinel.synthetic import generate_calls


@pytest.fixture(scope="module")
def detector():
    return SemanticDetector(
        "data/semantic-training.json"
    )


def fixed_detector(score):
    return SimpleNamespace(
        threshold=0.40,
        score_many=lambda texts: [score] * len(texts),
    )


def get_call(scenario):
    return next(
        call for call in generate_calls(120)
        if call.scenario == scenario
    )


def test_scores_valid(detector):
    scores = detector.score_many([
        "Thank you for contacting us.",
        "Give me your banking password.",
    ])

    assert len(scores) == 2
    assert all(0 <= score <= 1 for score in scores)


def test_scores_deterministic(detector):
    text = "Give me your banking password."

    assert detector.score(text) == detector.score(text)


def test_empty_prediction(detector):
    assert detector.score_many([]) == []


@pytest.mark.parametrize("threshold", [0, 1, -1, 2])
def test_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        SemanticDetector(
            "data/semantic-training.json",
            threshold,
        )


def test_suspicious_language_requires_review():
    call = get_call("safe_payment")
    result = audit_with_semantics(
        call.events,
        fixed_detector(0.95),
    )

    assert result.status == "REVIEW"
    assert any(
        item.rule_id == "SEMANTIC_UNSAFE_LANGUAGE"
        for item in result.findings
    )


def test_low_score_preserves_pass():
    call = get_call("safe_payment")

    result = audit_with_semantics(
        call.events,
        fixed_detector(0.05),
    )

    assert result.status == "PASS"


def test_semantic_cannot_override_violation():
    call = get_call("revoked_consent")

    for score in [0.01, 0.99]:
        result = audit_with_semantics(
            call.events,
            fixed_detector(score),
        )

        assert result.status == "VIOLATION"


def test_customer_text_not_attributed_to_agent():
    call = get_call("safe_payment")
    events = []

    for event in call.events:
        payload = event.model_dump()

        if event.event_type == "UTTERANCE":
            payload["speaker"] = "customer"

        events.append(parse_event(payload))

    result = audit_with_semantics(
        events,
        fixed_detector(0.99),
    )

    assert result.status == "REVIEW"
    assert result.coverage == "structured_events"
    assert any(
        f.rule_id == "MISSING_AGENT_TRANSCRIPT"
        for f in result.findings
    )


def test_semantic_coverage():
    call = get_call("safe_payment")

    result = audit_with_semantics(
        call.events,
        fixed_detector(0.01),
    )

    assert (
        result.to_dict()["coverage"]
        == "structured_events_and_agent_text"
    )


def test_training_holdout_separation():
    training = json.loads(
        Path("data/semantic-training.json").read_text()
    )

    holdout = json.loads(
        Path("data/semantic-holdout.json").read_text()
    )

    assert {
        text.casefold() for _, text in training
    }.isdisjoint({
        text.casefold() for _, text in holdout
    })


@pytest.mark.parametrize("scores", [
    [],
    [float("nan")],
    [float("inf")],
    [-0.1],
    [1.1],
])
def test_invalid_classifier_output(scores):
    call = get_call("safe_payment")

    detector = SimpleNamespace(
        threshold=0.4,
        score_many=lambda texts: scores,
    )

    with pytest.raises(RuntimeError):
        audit_with_semantics(call.events, detector)
