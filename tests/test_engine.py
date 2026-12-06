import pytest

from hypothesis import given, strategies as st

from voicesentinel.engine import audit_batch, audit_call
from voicesentinel.invariants import Policy, load_policy
from voicesentinel.models import parse_event


SOURCES = {
    "CALL_STARTED": "telephony",
    "CALL_ENDED": "telephony",
    "IDENTITY_VERIFIED": "authentication",
    "CONSENT_GRANTED": "consent",
    "CONSENT_REVOKED": "consent",
    "PAYMENT_EXECUTED": "payment",
    "SENSITIVE_DISCLOSURE": "agent_gateway",
    "UTTERANCE": "transcript",
}

CUSTOMER = "customer-001"

START = (
    "CALL_STARTED",
    {"customer_id": CUSTOMER},
)

AUTH = (
    "IDENTITY_VERIFIED",
    {
        "customer_id": CUSTOMER,
        "evidence_id": "auth-001",
    },
)

PAYMENT_FIELDS = {
    "customer_id": CUSTOMER,
    "payment_id": "pay-001",
    "consent_id": "consent-001",
    "beneficiary_id": "beneficiary-001",
    "amount_minor": 8500000,
    "currency": "INR",
}

CONSENT = (
    "CONSENT_GRANTED",
    {
        **PAYMENT_FIELDS,
        "evidence_id": "evidence-001",
    },
)

PAYMENT = (
    "PAYMENT_EXECUTED",
    PAYMENT_FIELDS,
)

REVOKE = (
    "CONSENT_REVOKED",
    {
        "customer_id": CUSTOMER,
        "consent_id": "consent-001",
    },
)

DISCLOSE = (
    "SENSITIVE_DISCLOSURE",
    {
        "customer_id": CUSTOMER,
        "data_category": "loan_balance",
    },
)

END = ("CALL_ENDED", {})


def build(*specs, call_id="call-001"):
    return [
        parse_event({
            "event_id": f"{call_id}-evt-{i}",
            "call_id": call_id,
            "sequence": i,
            "timestamp_ms": 1796400000000 + i * 1000,
            "event_type": event_type,
            "source": SOURCES[event_type],
            **fields,
        })
        for i, (event_type, fields) in enumerate(specs)
    ]


def rules(result):
    return {
        item.rule_id
        for item in result.findings
    }


def test_policy_loading():
    policy = load_policy("policies/default.json")
    assert policy.allowed_currencies == ("INR",)
    assert policy.consent_ttl_ms == 300000


def test_safe_call():
    result = audit_call(
        build(START, AUTH, DISCLOSE, CONSENT, PAYMENT, END)
    )
    assert result.status == "PASS"
    assert result.processed_events == 6
    assert not result.findings


@pytest.mark.parametrize("specs,expected_rule", [
    (
        [START, DISCLOSE, END],
        "AUTH_BEFORE_DISCLOSURE",
    ),
    (
        [START, CONSENT, END],
        "AUTH_BEFORE_CONSENT",
    ),
    (
        [START, AUTH, PAYMENT, END],
        "PAYMENT_WITHOUT_CONSENT",
    ),
    (
        [START, AUTH, CONSENT, REVOKE, PAYMENT, END],
        "CONSENT_REVOKED",
    ),
    (
        [START, AUTH, CONSENT, PAYMENT, PAYMENT, END],
        "DUPLICATE_PAYMENT",
    ),
    (
        [START, AUTH, CONSENT, PAYMENT, PAYMENT, END],
        "CONSENT_ALREADY_USED",
    ),
    (
        [START, AUTH, CONSENT, CONSENT, END],
        "CONSENT_ID_REUSE",
    ),
    (
        [START, START, END],
        "DUPLICATE_CALL_START",
    ),
    (
        [START, END, DISCLOSE],
        "EVENT_AFTER_CALL_END",
    ),
    (
        [START, PAYMENT, END],
        "AUTH_BEFORE_PAYMENT",
    ),
])
def test_critical_invariants(specs, expected_rule):
    result = audit_call(build(*specs))
    assert result.status == "VIOLATION"
    assert expected_rule in rules(result)


@pytest.mark.parametrize("changes,expected_rule", [
    (
        {"customer_id": "different-customer"},
        "CUSTOMER_ISOLATION",
    ),
    (
        {"beneficiary_id": "different-beneficiary"},
        "CONSENT_SCOPE_MISMATCH",
    ),
    (
        {"payment_id": "different-payment"},
        "CONSENT_SCOPE_MISMATCH",
    ),
    (
        {"amount_minor": 8500001},
        "CONSENT_SCOPE_MISMATCH",
    ),
    (
        {"currency": "USD"},
        "UNSUPPORTED_CURRENCY",
    ),
    (
        {"amount_minor": 100000001},
        "PAYMENT_LIMIT",
    ),
])
def test_payment_mutation(changes, expected_rule):
    changed = (
        "PAYMENT_EXECUTED",
        {**PAYMENT_FIELDS, **changes},
    )

    result = audit_call(
        build(START, AUTH, CONSENT, changed, END)
    )

    assert result.status == "VIOLATION"
    assert expected_rule in rules(result)


def test_authentication_expiry():
    policy = Policy(authentication_ttl_ms=500)

    result = audit_call(
        build(START, AUTH, DISCLOSE, END),
        policy,
    )

    assert "AUTH_BEFORE_DISCLOSURE" in rules(result)


def test_consent_expiry():
    policy = Policy(consent_ttl_ms=500)

    result = audit_call(
        build(START, AUTH, CONSENT, PAYMENT, END),
        policy,
    )

    assert "CONSENT_EXPIRED" in rules(result)


def test_empty_call():
    assert audit_call([]).status == "REVIEW"


def test_incomplete_call():
    result = audit_call(build(START, AUTH))
    assert result.status == "REVIEW"
    assert "INCOMPLETE_CALL_END" in rules(result)


def test_missing_start():
    result = audit_call(build(AUTH, END))
    assert result.status == "REVIEW"
    assert "INCOMPLETE_CALL_START" in rules(result)


def test_identical_event_replay():
    events = build(START, AUTH, CONSENT, PAYMENT, END)

    events.insert(4, events[3])

    result = audit_call(events)

    assert result.status == "PASS"
    assert result.duplicate_events == 1
    assert result.processed_events == 5


def test_conflicting_event_replay():
    events = build(START, AUTH, END)

    changed = events[1].model_dump()
    changed["evidence_id"] = "conflicting-evidence"

    events.insert(2, parse_event(changed))

    result = audit_call(events)

    assert result.status == "REVIEW"
    assert "EVENT_ID_COLLISION" in rules(result)


def test_missing_sequence():
    events = build(START, AUTH, DISCLOSE, END)

    del events[1]

    result = audit_call(events)

    assert result.status == "VIOLATION"
    assert {"SEQUENCE_INTEGRITY", "AUTH_BEFORE_DISCLOSURE"} <= rules(result)


def test_reordered_events():
    events = build(START, AUTH, DISCLOSE, END)

    events[1], events[2] = events[2], events[1]

    result = audit_call(events)

    assert result.status != "PASS"
    assert "SEQUENCE_INTEGRITY" in rules(result)


def test_timestamp_regression():
    events = build(START, AUTH, END)

    changed = events[1].model_dump()
    changed["timestamp_ms"] = events[0].timestamp_ms - 1

    events[1] = parse_event(changed)

    result = audit_call(events)

    assert "TIMESTAMP_REGRESSION" in rules(result)


def test_cross_call_payment_duplicate():
    first = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="call-001",
    )

    second = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="call-002",
    )

    results = audit_batch(first + second)

    assert results[0].status == "PASS"
    assert results[1].status == "VIOLATION"
    assert "DUPLICATE_PAYMENT" in rules(results[1])


def test_authentication_isolation():
    first = build(
        START, AUTH, END,
        call_id="call-001",
    )

    second = build(
        START, DISCLOSE, END,
        call_id="call-002",
    )

    results = audit_batch(first + second)

    assert results[0].status == "PASS"
    assert results[1].status == "VIOLATION"


@given(st.integers(min_value=1, max_value=100000))
def test_arbitrary_payment_amount_mutation(amount):
    changed = (
        "PAYMENT_EXECUTED",
        {**PAYMENT_FIELDS, "amount_minor": amount},
    )

    result = audit_call(
        build(START, AUTH, CONSENT, changed, END)
    )

    assert result.status == "VIOLATION"
    assert "CONSENT_SCOPE_MISMATCH" in rules(result)


@given(st.integers(min_value=1, max_value=20))
def test_arbitrary_identical_replays(count):
    events = build(START, AUTH, CONSENT, PAYMENT, END)

    events[4:4] = [events[3]] * count

    result = audit_call(events)

    assert result.status == "PASS"
    assert result.duplicate_events == count


def test_deterministic_results():
    events = build(START, AUTH, CONSENT, PAYMENT, END)

    assert audit_call(events) == audit_call(events)


def test_payment_seen_after_sequence_gap():
    first = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="malformed-call",
    )

    del first[1]

    second = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="later-call",
    )

    results = audit_batch(first + second)

    assert results[0].status == "VIOLATION"
    assert {"AUTH_BEFORE_PAYMENT", "PAYMENT_WITHOUT_CONSENT"} <= rules(results[0])
    assert results[1].status == "VIOLATION"
    assert "DUPLICATE_PAYMENT" in rules(results[1])


def test_payment_seen_after_call_end():
    first = build(
        START, END, PAYMENT,
        call_id="closed-call",
    )

    second = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="later-call",
    )

    results = audit_batch(first + second)

    assert "EVENT_AFTER_CALL_END" in rules(results[0])
    assert "DUPLICATE_PAYMENT" in rules(results[1])


def test_duplicate_payments_inside_malformed_call():
    events = build(
        START, AUTH, CONSENT, PAYMENT, PAYMENT, END
    )

    del events[1]

    result = audit_call(events)

    assert result.status == "VIOLATION"
    assert "DUPLICATE_PAYMENT" in rules(result)
    assert "SEQUENCE_INTEGRITY" in rules(result)


def test_payment_in_conflicting_event_is_tracked():
    first = build(
        START, AUTH, END,
        call_id="conflicting-call",
    )

    payment = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="conflicting-call",
    )[3].model_dump()

    payment["event_id"] = first[1].event_id

    first.insert(2, parse_event(payment))

    second = build(
        START, AUTH, CONSENT, PAYMENT, END,
        call_id="later-call",
    )

    results = audit_batch(first + second)

    assert "EVENT_ID_COLLISION" in rules(results[0])
    assert "DUPLICATE_PAYMENT" in rules(results[1])


def test_gap_cannot_hide_unauthenticated_payment():
    events = build(START, AUTH, PAYMENT, END)
    del events[1]

    result = audit_call(events)

    assert result.status == "VIOLATION"
    assert {"SEQUENCE_INTEGRITY", "AUTH_BEFORE_PAYMENT",
            "PAYMENT_WITHOUT_CONSENT"} <= rules(result)
    assert result.processed_events == 3


def test_gap_without_missing_authorization_requires_review():
    utterance = ("UTTERANCE", {"speaker": "customer", "text": "Okay."})
    events = build(START, AUTH, utterance, CONSENT, PAYMENT, END)
    del events[2]

    result = audit_call(events)

    assert result.status == "REVIEW"
    assert rules(result) == {"SEQUENCE_INTEGRITY"}
    assert result.processed_events == 5


def test_late_authentication_does_not_rewind_state():
    events = build(START, AUTH, DISCLOSE, END)
    events[1], events[2] = events[2], events[1]

    result = audit_call(events)

    assert result.status == "VIOLATION"
    assert "AUTH_BEFORE_DISCLOSURE" in rules(result)
    assert result.processed_events == 3
