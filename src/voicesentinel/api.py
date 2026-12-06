import os

from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from voicesentinel.invariants import load_policy
from voicesentinel.models import parse_event
from voicesentinel.semantic import SemanticDetector
from voicesentinel.storage import AuditConflict, AuditStore


class AuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[dict] = Field(
        min_length=1,
        max_length=1000,
    )


def create_app(
    database=None,
    detector=None,
    policy=None,
):
    app = FastAPI(
        title="VoiceSentinel",
        description="Financial voice agent safety verification",
        version="1.0.0",
    )

    store = AuditStore(
        database or os.getenv(
            "VOICESENTINEL_DB",
            "reports/audits.sqlite3",
        )
    )

    detector = detector or SemanticDetector(
        "data/semantic-training.json"
    )

    policy = policy or load_policy(
        "policies/default.json"
    )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return JSONResponse(
            status_code=422,
            content={"detail": "Invalid audit request."},
        )

    @app.get("/health")
    def health():
        return {
            "status": "ok",
            "policy_version": policy.version,
        }

    @app.post("/audit")
    def audit(request: AuditRequest):
        try:
            events = [
                parse_event(e) for e in request.events
            ]

            return store.audit(events, detector, policy)

        except AuditConflict as exc:
            raise HTTPException(409, str(exc)) from exc

        except (ValidationError, ValueError) as exc:
            raise HTTPException(
                422,
                "Invalid conversation events.",
            ) from exc

    @app.get("/audits")
    def audits(
        status: Literal[
            "PASS", "REVIEW", "VIOLATION"
        ] | None = None,
        limit: int = Query(100, ge=1, le=1000),
        offset: int = Query(0, ge=0),
    ):
        return store.list_results(status, limit, offset)

    @app.get("/audits/{call_id}")
    def get_audit(call_id: str):
        result = store.get(call_id)

        if result is None:
            raise HTTPException(404, "Audit not found.")

        return result

    @app.get("/summary")
    def summary():
        return store.summary()


    from pathlib import Path
    from fastapi.responses import FileResponse
    from voicesentinel.synthetic import SCENARIOS, generate_calls

    @app.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(
            Path(__file__).with_name("dashboard.html")
        )

    @app.get("/scenarios")
    def scenarios():
        return list(SCENARIOS)

    @app.get("/demo/{scenario}")
    def demo(scenario: str, seed: int = Query(42, ge=0, le=10**9)):
        if scenario not in SCENARIOS:
            raise HTTPException(404, "Unknown scenario.")

        call = next(
            c for c in generate_calls(len(SCENARIOS), seed)
            if c.scenario == scenario
        )

        return {
            "events": [e.model_dump() for e in call.events]
        }


    @app.get("/benchmarks")
    def benchmarks():
        import json
        from pathlib import Path

        reports = {}

        for name, filename in {
            "performance": "performance.json",
            "semantic": "semantic-metrics.json",
            "stress": "semantic-stress.json",
        }.items():
            path = Path("reports") / filename

            try:
                reports[name] = (
                    json.loads(path.read_text())
                    if path.exists()
                    else None
                )
            except (OSError, ValueError):
                raise HTTPException(
                    503, "Benchmark report unavailable."
                )

        return reports

    from voicesentinel.workspace import register_workspace
    register_workspace(app, store, detector, policy)

    return app
