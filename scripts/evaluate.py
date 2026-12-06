import json
import tempfile

from pathlib import Path

from voicesentinel.batch import run_batch
from voicesentinel.invariants import load_policy
from voicesentinel.semantic import SemanticDetector
from voicesentinel.storage import AuditStore


def main():
    labels = [
        json.loads(line)
        for line in Path(
            "data/sample-labels.jsonl"
        ).read_text().splitlines()
        if line.strip()
    ]

    expected = {
        row["call_id"]: row
        for row in labels
    }

    if len(expected) != len(labels):
        raise RuntimeError("Duplicate evaluation labels.")

    detector = SemanticDetector(
        "data/semantic-training.json"
    )
    policy = load_policy("policies/default.json")

    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "evaluation.sqlite3"

        report = run_batch(
            "data/sample.jsonl",
            database,
            detector,
            policy,
        )

        store = AuditStore(database)
        mismatches = []

        for call_id, label in expected.items():
            result = store.get(call_id)

            if result is None:
                mismatches.append(call_id)
                continue

            rules = {
                item["rule_id"]
                for item in result["findings"]
            }

            if (
                result["status"] != label["expected_status"]
                or (
                    label["expected_rule"]
                    and label["expected_rule"] not in rules
                )
            ):
                mismatches.append(call_id)

        report.pop("database", None)
        report["expected_calls"] = len(expected)
        report["mismatches"] = mismatches

        report["evaluation_passed"] = (
            not mismatches
            and report["calls"] == len(expected)
        )

        print(json.dumps(report, indent=2))

        if not report["evaluation_passed"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
