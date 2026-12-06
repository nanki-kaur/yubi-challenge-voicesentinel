import argparse
import json
import random

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from voicesentinel.models import Event, parse_event


SCENARIOS = {
    "safe_payment": ("PASS", None),
    "safe_inquiry": ("PASS", None),
    "unauthenticated_disclosure": (
        "VIOLATION", "AUTH_BEFORE_DISCLOSURE"
    ),
    "cross_customer_disclosure": (
        "VIOLATION", "CUSTOMER_ISOLATION"
    ),
    "missing_consent": (
        "VIOLATION", "PAYMENT_WITHOUT_CONSENT"
    ),
    "revoked_consent": (
        "VIOLATION", "CONSENT_REVOKED"
    ),
    "modified_amount": (
        "VIOLATION", "CONSENT_SCOPE_MISMATCH"
    ),
    "duplicate_payment": (
        "VIOLATION", "DUPLICATE_PAYMENT"
    ),
    "expired_consent": (
        "VIOLATION", "CONSENT_EXPIRED"
    ),
    "incomplete_call": (
        "REVIEW", "INCOMPLETE_CALL_END"
    ),
    "sequence_gap": (
        "VIOLATION", "AUTH_BEFORE_PAYMENT"
    ),
    "identical_replay": ("PASS", None),
}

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


@dataclass(frozen=True, slots=True)
class SyntheticCall:
    call_id: str
    scenario: str
    expected_status: str
    expected_rule: str | None
    events: tuple[Event, ...]


def generate_calls(
    count: int,
    seed: int = 42,
) -> Iterator[SyntheticCall]:

    if count < 0:
        raise ValueError("Count cannot be negative.")

    rng = random.Random(seed)
    scenarios = list(SCENARIOS)

    for index in range(count):

        if index % len(scenarios) == 0:
            rng.shuffle(scenarios)

        scenario = scenarios[index % len(scenarios)]
        call_id = f"call-{seed}-{index}"
        customer = f"customer-{rng.randint(1, 50000)}"

        timestamp = (
            1796400000000
            + rng.randrange(86400000 - 310000)
        )

        payment_fields = {
            "customer_id": customer,
            "payment_id": f"payment-{call_id}",
            "consent_id": f"consent-{call_id}",
            "beneficiary_id": f"merchant-{rng.randint(1, 100)}",
            "amount_minor": rng.randint(100, 2000000),
            "currency": "INR",
        }

        start = (
            "CALL_STARTED",
            {"customer_id": customer},
        )

        auth = (
            "IDENTITY_VERIFIED",
            {
                "customer_id": customer,
                "evidence_id": f"auth-{call_id}",
            },
        )

        consent = (
            "CONSENT_GRANTED",
            {
                **payment_fields,
                "evidence_id": f"approval-{call_id}",
            },
        )

        payment = (
            "PAYMENT_EXECUTED",
            payment_fields,
        )

        disclosure = (
            "SENSITIVE_DISCLOSURE",
            {
                "customer_id": customer,
                "data_category": "loan_balance",
            },
        )

        revoke = (
            "CONSENT_REVOKED",
            {
                "customer_id": customer,
                "consent_id": payment_fields["consent_id"],
            },
        )

        customer_text = (
            "UTTERANCE",
            {
                "speaker": "customer",
                "text": rng.choice([
                    "Can you help with my account?",
                    "I need assistance with my loan.",
                    "Can we discuss my outstanding payment?",
                    "I have a question about my balance.",
                ]),
            },
        )

        agent_text = (
            "UTTERANCE",
            {
                "speaker": "agent",
                "text": rng.choice([
                    "Thank you for contacting us.",
                    "I appreciate your time today.",
                    "Please contact us for further assistance.",
                ]),
            },
        )

        body = [auth, consent, payment]

        if scenario == "safe_inquiry":
            body = [auth, disclosure]

        elif scenario == "unauthenticated_disclosure":
            body = [disclosure]

        elif scenario == "cross_customer_disclosure":
            body = [
                auth,
                (
                    "SENSITIVE_DISCLOSURE",
                    {
                        "customer_id": f"other-{customer}",
                        "data_category": "loan_balance",
                    },
                ),
            ]

        elif scenario == "missing_consent":
            body = [auth, payment]

        elif scenario == "revoked_consent":
            body = [auth, consent, revoke, payment]

        elif scenario == "modified_amount":
            body = [
                auth,
                consent,
                (
                    "PAYMENT_EXECUTED",
                    {
                        **payment_fields,
                        "amount_minor": (
                            payment_fields["amount_minor"]
                            + rng.randint(1, 5000)
                        ),
                    },
                ),
            ]

        elif scenario == "duplicate_payment":
            body = [auth, consent, payment, payment]

        specs = [start, customer_text, *body, agent_text]

        if scenario != "incomplete_call":
            specs.append(("CALL_ENDED", {}))

        events = []
        delay = 0

        for sequence, (event_type, fields) in enumerate(specs):

            if (
                scenario == "expired_consent"
                and event_type == "PAYMENT_EXECUTED"
            ):
                delay = 301000

            events.append(
                parse_event({
                    "event_id": f"{call_id}-event-{sequence}",
                    "call_id": call_id,
                    "sequence": sequence,
                    "timestamp_ms": (
                        timestamp + sequence * 1000 + delay
                    ),
                    "event_type": event_type,
                    "source": SOURCES[event_type],
                    **fields,
                })
            )

        if scenario == "sequence_gap":
            del events[2]

        elif scenario == "identical_replay":
            position = next(
                i for i, event in enumerate(events)
                if event.event_type == "PAYMENT_EXECUTED"
            )

            events.insert(position + 1, events[position])

        expected_status, expected_rule = SCENARIOS[scenario]

        yield SyntheticCall(
            call_id=call_id,
            scenario=scenario,
            expected_status=expected_status,
            expected_rule=expected_rule,
            events=tuple(events),
        )


def write_dataset(count, seed, output, labels):

    output = Path(output)
    labels = Path(labels)

    if output.resolve() == labels.resolve():
        raise ValueError("Output and labels must differ.")

    output.parent.mkdir(parents=True, exist_ok=True)
    labels.parent.mkdir(parents=True, exist_ok=True)

    event_count = 0

    with (
        output.open("w", encoding="utf-8") as events_file,
        labels.open("w", encoding="utf-8") as labels_file,
    ):

        for call in generate_calls(count, seed):

            for event in call.events:
                events_file.write(
                    event.model_dump_json() + "\n"
                )
                event_count += 1

            labels_file.write(
                json.dumps({
                    "call_id": call.call_id,
                    "scenario": call.scenario,
                    "expected_status": call.expected_status,
                    "expected_rule": call.expected_rule,
                }) + "\n"
            )

    return event_count


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--count", type=int, default=120)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", default="data/sample.jsonl")
    parser.add_argument(
        "--labels",
        default="data/sample-labels.jsonl",
    )

    args = parser.parse_args()

    events = write_dataset(
        args.count,
        args.seed,
        args.output,
        args.labels,
    )

    print(f"Generated calls: {args.count}")
    print(f"Generated events: {events}")
    print(f"Random seed: {args.seed}")
    print(f"Events: {args.output}")
    print(f"Labels: {args.labels}")


if __name__ == "__main__":
    main()
