from collections import Counter, defaultdict

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from voicesentinel.models import parse_event
from voicesentinel.storage import AuditConflict


class BatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[dict] = Field(
        min_length=1,
        max_length=10000,
    )


def register_workspace(app, store, detector, policy):

    @app.get("/policy")
    def active_policy():
        return {
            **policy.model_dump(),
            "semantic_review_threshold": detector.threshold,
        }

    @app.post("/audit/batch")
    def audit_batch(request: BatchRequest):
        groups = defaultdict(list)

        for index, payload in enumerate(request.events, 1):
            try:
                event = parse_event(payload)
            except ValueError as exc:
                raise HTTPException(
                    422, f"Invalid event at position {index}."
                ) from exc

            groups[event.call_id].append(event)

            if len(groups[event.call_id]) > 1000:
                raise HTTPException(
                    422, "Conversation event limit exceeded."
                )

        counts = Counter({
            "PASS": 0,
            "REVIEW": 0,
            "VIOLATION": 0,
        })

        rules = Counter()
        conflicts = []

        for call_id, events in groups.items():
            try:
                result = store.audit(
                    events, detector, policy
                )
            except AuditConflict:
                conflicts.append({
                    "call_id": call_id,
                    "message": "Conflicting conversation replay.",
                })
                continue

            counts[result["status"]] += 1

            rules.update(
                finding["rule_id"]
                for finding in result["findings"]
            )

        return {
            "calls": len(groups),
            "events": len(request.events),
            "completed": sum(counts.values()),
            "counts": dict(counts),
            "rule_distribution": dict(rules),
            "conflicts": conflicts,
        }
