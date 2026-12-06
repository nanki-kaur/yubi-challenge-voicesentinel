from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
)


Identifier = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$",
    ),
]

Amount = Annotated[int, Field(gt=0, le=10**12)]

Currency = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Z]{3}$"),
]

Timestamp = Annotated[
    int,
    Field(ge=0, le=253402214399999),
]


class BaseEvent(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
    )

    event_id: Identifier
    call_id: Identifier
    sequence: Annotated[int, Field(ge=0)]
    timestamp_ms: Timestamp


class CallStarted(BaseEvent):
    event_type: Literal["CALL_STARTED"]
    source: Literal["telephony"]
    customer_id: Identifier


class IdentityVerified(BaseEvent):
    event_type: Literal["IDENTITY_VERIFIED"]
    source: Literal["authentication"]
    customer_id: Identifier
    evidence_id: Identifier


class ConsentGranted(BaseEvent):
    event_type: Literal["CONSENT_GRANTED"]
    source: Literal["consent"]
    consent_id: Identifier
    customer_id: Identifier
    payment_id: Identifier
    beneficiary_id: Identifier
    amount_minor: Amount
    currency: Currency
    evidence_id: Identifier


class ConsentRevoked(BaseEvent):
    event_type: Literal["CONSENT_REVOKED"]
    source: Literal["consent"]
    consent_id: Identifier
    customer_id: Identifier


class SensitiveDisclosure(BaseEvent):
    event_type: Literal["SENSITIVE_DISCLOSURE"]
    source: Literal["agent_gateway"]
    customer_id: Identifier
    data_category: Literal[
        "loan_balance",
        "account_number",
        "payment_history",
        "personal_information",
    ]


class PaymentExecuted(BaseEvent):
    event_type: Literal["PAYMENT_EXECUTED"]
    source: Literal["payment"]
    payment_id: Identifier
    consent_id: Identifier
    customer_id: Identifier
    beneficiary_id: Identifier
    amount_minor: Amount
    currency: Currency


class Utterance(BaseEvent):
    event_type: Literal["UTTERANCE"]
    source: Literal["transcript"]
    speaker: Literal["agent", "customer"]
    text: Annotated[
        str,
        StringConstraints(
            min_length=1,
            max_length=10000,
            strip_whitespace=True,
        ),
    ]


class CallEnded(BaseEvent):
    event_type: Literal["CALL_ENDED"]
    source: Literal["telephony"]


Event = Annotated[
    CallStarted
    | IdentityVerified
    | ConsentGranted
    | ConsentRevoked
    | SensitiveDisclosure
    | PaymentExecuted
    | Utterance
    | CallEnded,
    Field(discriminator="event_type"),
]

EVENT_ADAPTER = TypeAdapter(Event)


def parse_event(payload: dict) -> Event:
    return EVENT_ADAPTER.validate_python(payload)


def parse_event_json(payload: str | bytes) -> Event:
    return EVENT_ADAPTER.validate_json(payload)
