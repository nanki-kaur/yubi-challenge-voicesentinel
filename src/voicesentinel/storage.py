import hashlib
import json
import sqlite3

from contextlib import closing
from dataclasses import replace
from pathlib import Path

from voicesentinel.invariants import Policy, finding
from voicesentinel.models import PaymentExecuted
from voicesentinel.semantic import audit_with_semantics


class AuditConflict(ValueError):
    pass


class AuditStore:

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with closing(self.connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode=WAL")

            conn.executescript("""
                CREATE TABLE IF NOT EXISTS audits (
                    call_id TEXT PRIMARY KEY,
                    fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS payments (
                    payment_id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS audit_status_idx
                ON audits(status);
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=30)

    def audit(self, events, detector, policy=None):
        events = list(events)

        if not events:
            raise ValueError("Empty conversation.")

        call_id = events[0].call_id

        if any(e.call_id != call_id for e in events):
            raise ValueError("Mixed conversation identifiers.")

        policy = policy or Policy()

        payload = json.dumps(
            [e.model_dump() for e in events],
            sort_keys=True,
            separators=(",", ":"),
        )

        fingerprint = hashlib.sha256(
            payload.encode()
        ).hexdigest()

        payments = [
            e for e in events
            if isinstance(e, PaymentExecuted)
        ]

        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")

            existing = conn.execute(
                "SELECT fingerprint, result FROM audits "
                "WHERE call_id = ?",
                (call_id,),
            ).fetchone()

            if existing:
                if existing[0] != fingerprint:
                    raise AuditConflict(
                        "Conflicting conversation replay."
                    )

                return json.loads(existing[1])

            ledger = {
                e.payment_id
                for e in payments
                if conn.execute(
                    "SELECT 1 FROM payments WHERE payment_id = ?",
                    (e.payment_id,),
                ).fetchone()
            }

            previous_payments = ledger.copy()

            result = audit_with_semantics(
                events,
                detector,
                policy,
                ledger,
            )

            findings = list(result.findings)

            for event in payments:
                if event.payment_id not in previous_payments:
                    continue

                already_reported = any(
                    f.rule_id == "DUPLICATE_PAYMENT"
                    and f.event_id == event.event_id
                    for f in findings
                )

                if not already_reported:
                    findings.append(finding(
                        "DUPLICATE_PAYMENT",
                        event,
                        "Payment observed in another audit.",
                    ))

            result = replace(
                result,
                findings=tuple(findings),
            )

            conn.executemany(
                "INSERT OR IGNORE INTO payments VALUES (?, ?)",
                [(e.payment_id, call_id) for e in payments],
            )

            encoded = json.dumps(result.to_dict())

            conn.execute(
                "INSERT INTO audits VALUES (?, ?, ?, ?)",
                (call_id, fingerprint, result.status, encoded),
            )

            return json.loads(encoded)

    def get(self, call_id):
        with closing(self.connect()) as conn:
            row = conn.execute(
                "SELECT result FROM audits WHERE call_id = ?",
                (call_id,),
            ).fetchone()

        return json.loads(row[0]) if row else None

    def list_results(self, status=None, limit=100, offset=0):
        query = "SELECT result FROM audits"
        params = []

        if status:
            query += " WHERE status = ?"
            params.append(status)

        query += " ORDER BY rowid DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with closing(self.connect()) as conn:
            rows = conn.execute(query, params).fetchall()

        return [json.loads(row[0]) for row in rows]

    def summary(self):
        with closing(self.connect()) as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) FROM audits GROUP BY status"
            ).fetchall()

        counts = {"PASS": 0, "REVIEW": 0, "VIOLATION": 0}
        counts.update(dict(rows))

        return {
            "total": sum(counts.values()),
            "counts": counts,
        }
