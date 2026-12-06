import argparse
import json
import math
import os
import platform
import resource
import statistics
import tempfile
import time

from collections import Counter
from pathlib import Path

from voicesentinel.engine import audit_call
from voicesentinel.invariants import load_policy
from voicesentinel.semantic import (
    SemanticDetector,
    audit_with_semantics,
)
from voicesentinel.storage import AuditStore
from voicesentinel.synthetic import generate_calls


def percentile(values, fraction):
    index = max(0, math.ceil(len(values) * fraction) - 1)
    return values[index]


def benchmark(name, count, seed, audit):
    durations = []
    expected = Counter()
    observed = Counter()

    correct = 0
    false_passes = 0
    rule_misses = 0
    total_events = 0

    started = time.perf_counter()

    for index, call in enumerate(generate_calls(count, seed)):
        before = time.perf_counter_ns()

        result = audit(call.events)

        durations.append(
            (time.perf_counter_ns() - before) / 1e6
        )

        if not isinstance(result, dict):
            result = result.to_dict()

        status = result["status"]

        expected[call.expected_status] += 1
        observed[status] += 1
        total_events += len(call.events)

        if status == call.expected_status:
            correct += 1

        if (
            call.expected_status == "VIOLATION"
            and status == "PASS"
        ):
            false_passes += 1

        rules = {
            finding["rule_id"]
            for finding in result["findings"]
        }

        if call.expected_rule and call.expected_rule not in rules:
            rule_misses += 1

        if (index + 1) % 20000 == 0:
            print(
                f"{name}: {index + 1}/{count} calls",
                flush=True,
            )

    elapsed = time.perf_counter() - started
    durations.sort()

    peak_rss = resource.getrusage(
        resource.RUSAGE_SELF
    ).ru_maxrss

    divisor = (
        1024**2 if platform.system() == "Darwin"
        else 1024
    )

    report = {
        "mode": name,
        "calls": count,
        "events": total_events,
        "seed": seed,
        "elapsed_seconds": round(elapsed, 4),
        "calls_per_second": round(count / elapsed, 2),
        "events_per_second": round(total_events / elapsed, 2),
        "mean_latency_ms": round(statistics.mean(durations), 4),
        "p50_latency_ms": round(percentile(durations, 0.50), 4),
        "p95_latency_ms": round(percentile(durations, 0.95), 4),
        "p99_latency_ms": round(percentile(durations, 0.99), 4),
        "max_latency_ms": round(max(durations), 4),
        "process_peak_rss_mb": round(peak_rss / divisor, 2),
        "expected_counts": dict(expected),
        "observed_counts": dict(observed),
        "correct": correct,
        "incorrect": count - correct,
        "accuracy": correct / count,
        "critical_false_passes": false_passes,
        "expected_rule_misses": rule_misses,
    }

    print(json.dumps(report, indent=2), flush=True)

    return report


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--count", type=int, default=100000)
    parser.add_argument("--storage-count", type=int, default=1200)
    parser.add_argument("--seed", type=int, default=2026)

    args = parser.parse_args()

    if min(args.count, args.storage_count) <= 0:
        parser.error("Counts must be positive.")

    policy = load_policy("policies/default.json")

    detector = SemanticDetector(
        "data/semantic-training.json"
    )

    structured_ledger = set()
    hybrid_ledger = set()

    reports = [
        benchmark(
            "deterministic",
            args.count,
            args.seed,
            lambda events: audit_call(
                events, policy, structured_ledger
            ),
        ),
        benchmark(
            "hybrid",
            args.count,
            args.seed,
            lambda events: audit_with_semantics(
                events, detector, policy, hybrid_ledger
            ),
        ),
    ]

    with tempfile.TemporaryDirectory() as directory:
        store = AuditStore(
            Path(directory) / "benchmark.sqlite3"
        )

        reports.append(benchmark(
            "persistent",
            args.storage_count,
            args.seed,
            lambda events: store.audit(
                events, detector, policy
            ),
        ))

    output = {
        "environment": {
            "platform": platform.platform(),
            "architecture": platform.machine(),
            "python": platform.python_version(),
            "logical_cpus": os.cpu_count(),
            "policy_version": policy.version,
            "semantic_threshold": detector.threshold,
            "execution": "sequential",
        },
        "assumptions": {
            "dataset": "synthetic structured conversations",
            "scenario_count": 12,
            "throughput_includes_generation": True,
            "latency_excludes_generation": True,
            "http_overhead_included": False,
            "model_training_included": False,
            "memory_measurement": "cumulative process peak RSS",
        },
        "benchmarks": reports,
    }

    path = Path("reports/performance.json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(output, indent=2) + "\n")

    print("Benchmark report:", path)


if __name__ == "__main__":
    main()
