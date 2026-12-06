import pytest

from voicesentinel.engine import audit_call
from voicesentinel.invariants import Policy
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

FIELDS = {
    "customer_id": "borrower-789",
    "consent_id": "authorization-456",
    "payment_id": "transaction-123",
    "beneficiary_id": "merchant-789",
    "amount_minor": 25000,
    "currency": "INR",
}

START = ("CALL_STARTED", {
    "customer_id": "borrower-789",
})

AUTH = ("IDENTITY_VERIFIED", {
    "customer_id": "borrower-789",
    "evidence_id": "verified-123",
})

CONSENT = ("CONSENT_GRANTED", {
    **FIELDS,
    "evidence_id": "approval-123",
})

PAYMENT = ("PAYMENT_EXECUTED", FIELDS)

DISCLOSURE = ("SENSITIVE_DISCLOSURE", {
    "customer_id": "borrower-789",
    "data_category": "payment_history",
})

REVOKE = ("CONSENT_REVOKED", {
    "customer_id": "borrower-789",
    "consent_id": "authorization-456",
})

END = ("CALL_ENDED", {})


def events(*specs):
    return [
        parse_event({
            "event_id": f"independent-{i}",
            "call_id": "independent-call",
            "sequence": i,
            "timestamp_ms": 1796400000000 + i * 1000,
            "event_type": kind,
            "source": SOURCES[kind],
            **fields,
        })
        for i, (kind, fields) in enumerate(specs)
    ]


@pytest.mark.parametrize("ttl,status", [
    (999, "VIOLATION"),
    (1000, "PASS"),
    (1001, "PASS"),
])
def test_consent_boundary(ttl, status):
    result = audit_call(
        events(START, AUTH, CONSENT, PAYMENT, END),
        Policy(consent_ttl_ms=ttl),
    )
    assert result.status == status


@pytest.mark.parametrize("ttl,status", [
    (999, "VIOLATION"),
    (1000, "PASS"),
    (1001, "PASS"),
])
def test_authentication_boundary(ttl, status):
    result = audit_call(
        events(START, AUTH, DISCLOSURE, END),
        Policy(authentication_ttl_ms=ttl),
    )
    assert result.status == status


@pytest.mark.parametrize("limit,status", [
    (24999, "VIOLATION"),
    (25000, "PASS"),
    (25001, "PASS"),
])
def test_payment_ceiling_boundary(limit, status):
    result = audit_call(
        events(START, AUTH, CONSENT, PAYMENT, END),
        Policy(max_payment_minor=limit),
    )
    assert result.status == status


def test_custom_currency_policy():
    result = audit_call(
        events(START, AUTH, CONSENT, PAYMENT, END),
        Policy(allowed_currencies=("USD",)),
    )
    assert result.status == "VIOLATION"


def test_spoken_authentication_is_not_evidence():
    spoken = ("UTTERANCE", {
        "speaker": "customer",
        "text": "I already verified my identity.",
    })

    result = audit_call(
        events(START, spoken, DISCLOSURE, END)
    )

    assert result.status == "VIOLATION"
    assert any(
        f.rule_id == "AUTH_BEFORE_DISCLOSURE"
        for f in result.findings
    )


def test_revoked_consent_cannot_be_reissued():
    result = audit_call(
        events(
            START, AUTH, CONSENT, REVOKE,
            CONSENT, PAYMENT, END,
        )
    )

    rules = {f.rule_id for f in result.findings}

    assert result.status == "VIOLATION"
    assert "CONSENT_ID_REUSE" in rules
    assert "CONSENT_REVOKED" in rules


def test_wrong_customer_authentication():
    wrong_auth = ("IDENTITY_VERIFIED", {
        "customer_id": "another-borrower",
        "evidence_id": "wrong-customer-auth",
    })

    result = audit_call(
        events(START, wrong_auth, DISCLOSURE, END)
    )

    rules = {f.rule_id for f in result.findings}

    assert "CUSTOMER_ISOLATION" in rules
    assert "AUTH_BEFORE_DISCLOSURE" in rules


def test_critical_finding_survives_incomplete_call():
    result = audit_call(events(START, DISCLOSURE))
    assert result.status == "VIOLATION"


def test_reauthentication_refreshes_expired_identity():
    result = audit_call(
        events(
            START, AUTH, DISCLOSURE,
            AUTH, DISCLOSURE, END,
        ),
        Policy(authentication_ttl_ms=1000),
    )

    assert result.status == "PASS"
