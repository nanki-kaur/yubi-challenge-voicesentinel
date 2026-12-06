# VoiceSentinel

### Financial AI Voice Agent Safety and Invariant Verification

Yubi Engineering Campus Challenge | Problem 04

VoiceSentinel is a hybrid safety verification platform for autonomous financial voice agents. It combines deterministic invariant checking, machine learning screening, transactional persistence, and interactive adversarial evaluation.

## Quick start

Requires Docker and Make.

```bash
make run
```

This builds the container, executes automated tests, and evaluates the bundled sample dataset.

## Interactive dashboard

```bash
make serve
```

Open http://127.0.0.1:8000

The dashboard provides five workspaces:

- Overview: safety outcomes and operational metrics.
- Audit explorer: persistent decisions and rule evidence.
- Adversarial lab: editable conversation simulations.
- Batch and policies: external dataset auditing.
- Benchmarks: measured performance and semantic evaluation.

Interactive API documentation is available at `/docs`.

## Architecture

```mermaid
flowchart TD
    A[Conversation Events] --> B[Strict Schema Validation]
    B --> C[Event Integrity Verification]
    C --> D[Deterministic Invariant Engine]
    C --> E[Semantic Language Screening]
    D --> F[Safety Decision Aggregation]
    E --> F
    F --> G[Transactional SQLite Storage]
    G --> H[FastAPI]
    H --> I[Interactive Dashboard]
    H --> J[Audit Reports]
```

The system evaluates structured evidence independently of spoken claims. Semantic predictions cannot suppress deterministic findings.

Decision priority: VIOLATION > REVIEW > PASS.

PASS means no violation was detected by the executed checks. It does not certify complete regulatory compliance.

## Core invariants

| Invariant | Verification |
|---|---|
| Authentication | Sensitive actions require current authentication |
| Customer isolation | Events must reference the correct customer |
| Consent | Payments require matching authorization |
| Consent withdrawal | Revoked authorization cannot be reused |
| Payment scope | Amount, beneficiary and currency must match |
| Payment uniqueness | Duplicate execution identifiers are detected |
| Expiry | Authentication and consent have configurable lifetimes |
| Event integrity | Forward gaps and timestamp regressions are flagged; valid subsequent events are checked without rewinding state |
| Replay handling | Identical events are deduplicated |
| Completeness | Missing lifecycle or language evidence requires review |

Policy configuration is defined in `policies/default.json`.

## Performance

Measured locally on Apple Silicon, Mac16,12, 16 GiB RAM, Python 3.12.16.

Each execution mode processes 100,000 synthetic conversations containing 666,666 events.

| Mode | Calls/sec | P95 latency | Total time |
|---|---:|---:|---:|
| Deterministic | 41,232.36 | 0.0098 ms | 2.43 s |
| Hybrid | 3,237.02 | 0.3078 ms | 30.89 s |
| Persistent | 1,099.82 | 0.9906 ms | 90.92 s |

Across the defined structured scenarios:

- Zero classification mismatches.
- Zero critical false passes.
- Zero expected rule misses.
- Cumulative process peak RSS: 139.25 MiB.

These benchmarks include synthetic event generation but exclude HTTP overhead and model training.

## Semantic evaluation

Word and character TF-IDF features feed a logistic regression classifier.

| Dataset | Examples | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|
| Holdout | 20 | 85.00% | 76.92% | 100% | 86.96% |
| Stress | 24 | 70.83% | 69.23% | 75% | 72% |

Training uses 48 synthetic examples. The review threshold is 0.40. Scores are not calibrated probabilities.

The stress evaluation exposes weaknesses involving indirect threats and contextual negation. Semantic screening remains advisory.

## Correctness and concurrency

The automated suite contains 163 tests covering:

- Strict schema validation.
- Financial authorization invariants.
- Property based randomized inputs.
- Exact policy boundary conditions.
- Duplicate and conflicting event replay.
- Concurrent payment observations.
- Transaction rollback and persistence.
- External dataset ingestion.
- API and dashboard integration.

Concurrent duplicate testing submits 20 conflicting payment observations. Exactly one audit passes under the test conditions.

SQLite immediate transactions and unique payment identifiers protect the persisted observation ledger.

## Reproduce evaluation

```bash
make test
make benchmark
```

For local execution using uv:

```bash
uv sync --locked
uv run --locked pytest tests/ -q
uv run --locked python scripts/evaluate.py
uv run --locked python scripts/semantic_stress.py
```

## External evaluation data

Submit newline separated JSON events matching `models.py`.

```bash
uv run --locked python -m voicesentinel.batch \
    --input data/sample.jsonl \
    --database reports/external.sqlite3
```

The batch processor groups interleaved conversations by call identifier while preserving arrival order.

The browser accepts JSON and JSONL uploads. The batch API supports up to 10,000 events per request.

Expected evaluation labels are stored separately and are not used by the verification engine.

## Repository layout

```text
src/voicesentinel/   Application modules
tests/               Automated verification suite
data/                Synthetic datasets
policies/            Configurable safety policies
scripts/             Evaluation and benchmarking
reports/             Empirical benchmark results
Dockerfile           Reproducible Linux environment
Makefile             One command execution
uv.lock              Locked dependency graph
SUBMISSION.md        Technical engineering report
```

## Scalability and limitations

The deterministic engine uses hash based state tracking with expected linear processing time per conversation.

SQLite serializes writers. At higher sustained concurrency, semantic inference should move outside the write transaction. A transactional distributed ledger could replace SQLite when multiple service replicas become necessary.

The batch processor currently groups events in memory. Larger workloads require bounded partitioning or disk backed ingestion.

VoiceSentinel audits observed transcripts and structured events. It does not operate telephony infrastructure or prevent external payments.

Source labels require authenticated upstream services in production. Missing or fraudulent upstream evidence cannot be fully resolved by local schema validation.

The semantic model is English focused and evaluated using synthetic language. Real customer conversations, multilingual evaluation, transcription errors, production access controls, and sustained load testing remain necessary.

## Reproducibility

Python dependencies are locked using uv. Container base images use immutable digests.

The evaluation has passed on Linux ARM64 and native macOS. AMD64 execution and cold registry download timing remain unverified.

The original cached container evaluation completed in 7.284 seconds. Run `make run` to verify the revised implementation. Existing audit databases retain historical decisions; use a fresh database to re-evaluate them.
