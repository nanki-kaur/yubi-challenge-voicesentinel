import json

import pytest

from hypothesis import given, strategies as st
from pydantic import ValidationError

from voicesentinel.models import (
    CallStarted,
    parse_event,
    parse_event_json,
)


def base_event(**changes):
    event = {
        "event_id": "evt-001",
        "call_id": "call-001",
        "sequence": 0,
        "timestamp_ms": 1796400000000,
        "event_type": "CALL_STARTED",
        "source": "telephony",
        "customer_id": "customer-001",
    }
    event.update(changes)
    return event


def payment_event(**changes):
    event = base_event(
        event_type="PAYMENT_EXECUTED",
        source="payment",
        sequence=4,
        payment_id="payment-001",
        consent_id="consent-001",
        beneficiary_id="beneficiary-001",
        amount_minor=8500000,
        currency="INR",
    )
    event.update(changes)
    return event


def test_valid_event():
    event = parse_event(base_event())
    assert isinstance(event, CallStarted)
    assert event.call_id == "call-001"


def test_json_roundtrip():
    payload = base_event()
    event = parse_event_json(json.dumps(payload))
    assert event.model_dump() == payload


@pytest.mark.parametrize("changes", [
    {"event_id": ""},
    {"event_id": "invalid identifier"},
    {"call_id": ""},
    {"sequence": -1},
    {"sequence": "0"},
    {"sequence": True},
    {"timestamp_ms": -1},
    {"timestamp_ms": "1796400000000"},
    {"event_type": "UNKNOWN"},
    {"source": "customer"},
    {"customer_id": ""},
    {"unexpected_field": "malicious"},
])
def test_invalid_event_rejected(changes):
    with pytest.raises(ValidationError):
        parse_event(base_event(**changes))


@pytest.mark.parametrize("field", [
    "event_id",
    "call_id",
    "sequence",
    "timestamp_ms",
    "event_type",
    "source",
    "customer_id",
])
def test_missing_required_field(field):
    payload = base_event()
    del payload[field]

    with pytest.raises(ValidationError):
        parse_event(payload)


def test_event_is_immutable():
    event = parse_event(base_event())

    with pytest.raises(ValidationError):
        event.sequence = 9


def test_valid_payment():
    event = parse_event(payment_event())

    assert event.amount_minor == 8500000
    assert event.currency == "INR"


@pytest.mark.parametrize("amount", [
    0,
    -1,
    12.5,
    "8500",
    True,
    10**12 + 1,
])
def test_invalid_payment_amount(amount):
    with pytest.raises(ValidationError):
        parse_event(payment_event(amount_minor=amount))


@pytest.mark.parametrize("currency", [
    "inr",
    "IN",
    "123",
    "",
])
def test_invalid_currency(currency):
    with pytest.raises(ValidationError):
        parse_event(payment_event(currency=currency))


@given(st.integers(max_value=0))
def test_nonpositive_amount_property(amount):
    with pytest.raises(ValidationError):
        parse_event(payment_event(amount_minor=amount))


@given(st.integers(min_value=1, max_value=10**12))
def test_valid_amount_preserved_exactly(amount):
    event = parse_event(payment_event(amount_minor=amount))
    assert event.amount_minor == amount


def test_transcript_cannot_assert_authentication():
    payload = base_event(
        event_type="IDENTITY_VERIFIED",
        source="transcript",
        evidence_id="fake-evidence",
    )

    with pytest.raises(ValidationError):
        parse_event(payload)


def test_customer_cannot_assert_payment_execution():
    with pytest.raises(ValidationError):
        parse_event(payment_event(source="customer"))
