import argparse
import json

from collections import Counter, defaultdict
from pathlib import Path

from voicesentinel.models import parse_event_json
from voicesentinel.invariants import load_policy
from voicesentinel.semantic import SemanticDetector
from voicesentinel.storage import AuditStore


def read_calls(path, max_events=1000000):
    groups = defaultdict(list)
    count = 0

    with Path(path).open(encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            if not line.strip():
                continue

            try:
                event = parse_event_json(line)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid event at line {number}"
                ) from exc

            count += 1

            if count > max_events:
                raise ValueError("Dataset event limit exceeded.")

            groups[event.call_id].append(event)

            if len(groups[event.call_id]) > 1000:
                raise ValueError("Conversation event limit exceeded.")

    if not groups:
        raise ValueError("Empty dataset.")

    return groups


def run_batch(path, database, detector, policy):
    if Path(path).resolve() == Path(database).resolve():
        raise ValueError("Dataset and database must differ.")

    groups = read_calls(path)
    store = AuditStore(database)

    counts = Counter({
        "PASS": 0,
        "REVIEW": 0,
        "VIOLATION": 0,
    })

    rules = Counter()

    for events in groups.values():
        result = store.audit(events, detector, policy)
        counts[result["status"]] += 1

        rules.update(
            item["rule_id"]
            for item in result["findings"]
        )

    return {
        "calls": len(groups),
        "events": sum(map(len, groups.values())),
        "counts": dict(counts),
        "rule_distribution": dict(rules),
        "database": str(database),
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--input", required=True)
    parser.add_argument(
        "--database",
        default="reports/batch.sqlite3",
    )
    parser.add_argument(
        "--policy",
        default="policies/default.json",
    )
    parser.add_argument(
        "--training",
        default="data/semantic-training.json",
    )

    args = parser.parse_args()

    report = run_batch(
        args.input,
        args.database,
        SemanticDetector(args.training),
        load_policy(args.policy),
    )

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
