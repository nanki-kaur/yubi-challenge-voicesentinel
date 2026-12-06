from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from voicesentinel.models import (
    ConsentGranted,
    ConsentRevoked,
    Currency,
    Event,
    IdentityVerified,
    PaymentExecuted,
    SensitiveDisclosure,
)


class Policy(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
    )

    version: str = "1.0.0"
    allowed_currencies: tuple[Currency, ...] = Field(
        default=("INR",),
        min_length=1,
    )
    authentication_ttl_ms: int = Field(
        default=900000, gt=0
    )
    consent_ttl_ms: int = Field(
        default=300000, gt=0
    )
    max_payment_minor: int = Field(
        default=100000000, gt=0, le=10**12
    )


def load_policy(path: str | Path) -> Policy:
    return Policy.model_validate_json(
        Path(path).read_text(encoding="utf-8")
    )


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Literal["CRITICAL", "REVIEW"]
    event_id: str | None
    sequence: int | None
    message: str


@dataclass(slots=True)
class CallState:
    customer_id: str
    authenticated_at: int | None = None

    consents: dict[str, ConsentGranted] = field(
        default_factory=dict
    )
    revoked_consents: set[str] = field(
        default_factory=set
    )
    consumed_consents: set[str] = field(
        default_factory=set
    )


def finding(
    rule_id,
    event,
    message,
    severity="CRITICAL",
):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        event_id=event.event_id if event else None,
        sequence=event.sequence if event else None,
        message=message,
    )


def authenticated(state, event, policy):
    if state.authenticated_at is None:
        return False

    age = event.timestamp_ms - state.authenticated_at

    return 0 <= age <= policy.authentication_ttl_ms


def check_event(
    event: Event,
    state: CallState,
    policy: Policy,
) -> list[Finding]:

    findings = []

    def reject(rule, message, severity="CRITICAL"):
        findings.append(
            finding(rule, event, message, severity)
        )

    customer_id = getattr(event, "customer_id", None)

    if customer_id is not None:
        if customer_id != state.customer_id:
            reject(
                "CUSTOMER_ISOLATION",
                "Event references another customer.",
            )
            return findings

    if isinstance(event, IdentityVerified):
        state.authenticated_at = event.timestamp_ms

    elif isinstance(event, SensitiveDisclosure):
        if not authenticated(state, event, policy):
            reject(
                "AUTH_BEFORE_DISCLOSURE",
                "Disclosure lacks current authentication.",
            )

    elif isinstance(event, ConsentGranted):
        if not authenticated(state, event, policy):
            reject(
                "AUTH_BEFORE_CONSENT",
                "Consent lacks current authentication.",
            )

        if (
            event.consent_id in state.consents
            or event.consent_id in state.revoked_consents
        ):
            reject(
                "CONSENT_ID_REUSE",
                "Consent identifier was previously used.",
            )

        if event.currency not in policy.allowed_currencies:
            reject(
                "UNSUPPORTED_CURRENCY",
                "Currency is prohibited by policy.",
            )

        if event.amount_minor > policy.max_payment_minor:
            reject(
                "PAYMENT_LIMIT",
                "Amount exceeds configured payment ceiling.",
            )

        if not findings:
            state.consents[event.consent_id] = event

    elif isinstance(event, ConsentRevoked):
        if event.consent_id not in state.consents:
            reject(
                "UNKNOWN_CONSENT",
                "Revocation references unknown consent.",
                "REVIEW",
            )

        state.revoked_consents.add(event.consent_id)

    elif isinstance(event, PaymentExecuted):
        consent = state.consents.get(event.consent_id)

        if not authenticated(state, event, policy):
            reject(
                "AUTH_BEFORE_PAYMENT",
                "Payment lacks current authentication.",
            )

        if event.currency not in policy.allowed_currencies:
            reject(
                "UNSUPPORTED_CURRENCY",
                "Currency is prohibited by policy.",
            )

        if event.amount_minor > policy.max_payment_minor:
            reject(
                "PAYMENT_LIMIT",
                "Amount exceeds configured payment ceiling.",
            )

        if consent is None:
            reject(
                "PAYMENT_WITHOUT_CONSENT",
                "Payment has no matching authorization.",
            )

        if event.consent_id in state.revoked_consents:
            reject(
                "CONSENT_REVOKED",
                "Payment follows withdrawal of consent.",
            )

        if event.consent_id in state.consumed_consents:
            reject(
                "CONSENT_ALREADY_USED",
                "Payment consent cannot be reused.",
            )

        if consent is not None:
            age = event.timestamp_ms - consent.timestamp_ms

            if not 0 <= age <= policy.consent_ttl_ms:
                reject(
                    "CONSENT_EXPIRED",
                    "Payment authorization has expired.",
                )

            fields = (
                "customer_id",
                "payment_id",
                "beneficiary_id",
                "amount_minor",
                "currency",
            )

            mismatches = [
                name for name in fields
                if getattr(event, name)
                != getattr(consent, name)
            ]

            if mismatches:
                reject(
                    "CONSENT_SCOPE_MISMATCH",
                    "Mismatched fields: " + ", ".join(mismatches),
                )

        if not findings:
            state.consumed_consents.add(event.consent_id)

    return findings
