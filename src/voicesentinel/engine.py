from collections import defaultdict
from dataclasses import asdict, dataclass
from typing import Iterable

from voicesentinel.models import (
    CallEnded,
    CallStarted,
    Event,
    PaymentExecuted,
)

from voicesentinel.invariants import (
    CallState,
    Finding,
    Policy,
    check_event,
    finding,
)


@dataclass(frozen=True, slots=True)
class AuditResult:
    call_id: str | None
    policy_version: str
    processed_events: int
    duplicate_events: int
    findings: tuple[Finding, ...]
    coverage: str = "structured_events"

    @property
    def status(self):
        if any(
            item.severity == "CRITICAL"
            for item in self.findings
        ):
            return "VIOLATION"

        if self.findings:
            return "REVIEW"

        return "PASS"

    def to_dict(self):
        result = asdict(self)
        result["status"] = self.status
        return result


def audit_call(
    events: Iterable[Event],
    policy: Policy | None = None,
    payment_ledger: set[str] | None = None,
) -> AuditResult:

    policy = policy if policy is not None else Policy()

    ledger = (
        payment_ledger
        if payment_ledger is not None
        else set()
    )

    seen = {}
    findings = []

    state = None
    call_id = None

    expected_sequence = 0
    last_timestamp = None

    ended = False
    processed = 0
    duplicates = 0

    def report(rule, event, message, severity="REVIEW"):
        findings.append(
            finding(rule, event, message, severity)
        )

    for event in events:

        if call_id is None:
            call_id = event.call_id

        if event.call_id != call_id:
            report(
                "MIXED_CALL_IDS",
                event,
                "Event belongs to another call.",
            )
            continue

        previous = seen.get(event.event_id)

        if previous is not None:
            if previous == event:
                duplicates += 1
            else:
                report(
                    "EVENT_ID_COLLISION",
                    event,
                    "Identifier has conflicting payloads.",
                )
            if previous != event and isinstance(event, PaymentExecuted):
                ledger.add(event.payment_id)
            continue

        seen[event.event_id] = event

        if isinstance(event, PaymentExecuted):
            if event.payment_id in ledger:
                report(
                    "DUPLICATE_PAYMENT",
                    event,
                    "Payment identifier already observed.",
                    "CRITICAL",
                )

            ledger.add(event.payment_id)

        if event.sequence != expected_sequence:
            report(
                "SEQUENCE_INTEGRITY",
                event,
                f"Expected {expected_sequence}, "
                f"received {event.sequence}.",
            )
            if event.sequence < expected_sequence:
                continue

        if (
            last_timestamp is not None
            and event.timestamp_ms < last_timestamp
        ):
            report(
                "TIMESTAMP_REGRESSION",
                event,
                "Event timestamp moved backwards.",
            )
            continue

        expected_sequence = max(expected_sequence, event.sequence + 1)
        last_timestamp = event.timestamp_ms
        processed += 1

        if ended:
            report(
                "EVENT_AFTER_CALL_END",
                event,
                "Event occurred after call termination.",
                "CRITICAL",
            )
            continue

        if isinstance(event, CallStarted):
            if state is not None:
                report(
                    "DUPLICATE_CALL_START",
                    event,
                    "Active call was restarted.",
                    "CRITICAL",
                )
            else:
                state = CallState(
                    customer_id=event.customer_id
                )
            continue

        if state is None:
            report(
                "MISSING_CALL_START",
                event,
                "No valid call initialization exists.",
            )
            continue

        if isinstance(event, CallEnded):
            ended = True
            continue

        findings.extend(
            check_event(
                event,
                state,
                policy,
            )
        )

    if state is None:
        report(
            "INCOMPLETE_CALL_START",
            None,
            "Call initialization evidence is missing.",
        )

    if not ended:
        report(
            "INCOMPLETE_CALL_END",
            None,
            "Call termination evidence is missing.",
        )

    return AuditResult(
        call_id=call_id,
        policy_version=policy.version,
        processed_events=processed,
        duplicate_events=duplicates,
        findings=tuple(findings),
    )


def audit_batch(
    events: Iterable[Event],
    policy: Policy | None = None,
) -> list[AuditResult]:

    policy = policy if policy is not None else Policy()

    groups = defaultdict(list)

    for event in events:
        groups[event.call_id].append(event)

    ledger = set()

    return [
        audit_call(call_events, policy, ledger)
        for call_events in groups.values()
    ]
