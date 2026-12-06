# Problem 4: AI Voice Agent Safety & Invariant Verification

Project: VoiceSentinel

Candidate Name: Nanki Kaur Arora

Institution & Roll Identifier: VIT Chennai | 23BRS1337

GitHub Repository Link: https://github.com/nanki-kaur/yubi-challenge-voicesentinel

Target Commit Hash: a77f02d2322c8278ccc4299eafe71889d423a00e (implementation snapshot; final documentation commit SHA supplied to coordinator)

## 1. Problem Definition

Financial voice agents require consistent auditing across 100,000 daily calls. VoiceSentinel checks unauthorized disclosures, payment authorization, duplicate executions, event integrity and unsafe language.

## 2. Solution Approach with Use Case

Operators submit structured events and transcripts through the API, dashboard or batch CLI. The engine validates inputs, reconstructs call state and records rule findings. A separate classifier screens agent speech. For example, payment after consent withdrawal produces a critical violation regardless of model score. Ambiguous language is routed for review rather than treated as proof.

## 3. User Interface Design

Five workspaces expose audit statistics, searchable findings, editable adversarial scenarios, batch ingestion, active policies and benchmarks. Operators can export JSON evidence.

## 4. System Architecture & Technical Approach

Pydantic validates immutable event schemas. Dictionaries and sets track authorization and replay state. Expected processing time and worst-case memory are O(n) per conversation. Integer minor units preserve monetary precision. Consent binds the customer, payment, beneficiary, currency and amount.

Word and character TF-IDF feed logistic regression. Scores at or above 0.40 trigger review. Decision priority is VIOLATION > REVIEW > PASS. FastAPI exposes the service. SQLite WAL, immediate transactions, unique payment identifiers and SHA-256 fingerprints support persistent duplicate detection and idempotency.

## 5. Invariants, Concurrency & Edge Conditions

Disclosures require current authentication. Payments require matching, unexpired, unrevoked consent. Customer isolation and payment ceilings are checked. Forward sequence gaps retain integrity findings while subsequent valid events undergo authorization checks. Backward sequence numbers cannot rewind state. Missing evidence is flagged.

The 163-test suite covers schema validation, randomized inputs, policy boundaries, sequence gaps, replays, rollback and concurrency. Twenty simultaneous duplicate payment observations produce one passing audit and nineteen violations under the tested conditions. The system audits observed actions rather than blocking external payments.

## 6. Empirical Benchmarks & Performance Metrics

Sequential local runs used arm64, Python 3.12.16, 10 logical CPUs and 16 GiB RAM. Each mode processed 100,000 synthetic calls (666,666 events, twelve scenarios, seed 2026).

- Deterministic: 41,232.36 calls/s, P95 0.0098 ms, 2.43 s.
- Hybrid: 3,237.02 calls/s, P95 0.3078 ms, 30.89 s.
- Persistent: 1,099.82 calls/s, P95 0.9906 ms, 90.92 s.

All revised structured outcomes matched expected labels; zero critical false passes or expected rule misses. Cumulative peak RSS: 139.25 MiB. Throughput includes generation but excludes HTTP and model training. Sample evaluation covers 120 calls.

The 20-example semantic holdout achieved 85% accuracy and 100% recall. The 24-example stress split achieved 70.83% accuracy and 75% recall. Training uses 48 synthetic English examples. These unchanged language evaluations do not establish production accuracy.

## 7. Trade-Off Analysis & Scalability Limits

Lightweight inference avoids GPUs but misses indirect threats and struggles with negation. Scores are uncalibrated. SQLite serializes writers; at 10x sustained write throughput, move inference outside transactions while preserving atomic payment uniqueness. Distributed workers require a shared ledger. Partition or spool large interleaved batches to bound memory. Production needs authenticated upstream evidence, access controls and evaluation on real transcripts.

## 8. AI Assistance Audit Log

**Tools Used:** ChatGPT (GPT-6.2 during refinement) was used selectively for frontend UI scaffolding (`dashboard.html`), generating synthetic test utterances (`data/semantic-*.json`), expanding repetitive test fixtures, and drafting documentation. Core architecture, invariant definitions, concurrency handling, local benchmarking, and final code reviews were implemented and verified independently using VS Code, uv, pytest, Hypothesis, and Docker.

**Documented AI Flaw & Fix:** In `src/voicesentinel/engine.py`, an AI-assisted sequence check (`event.sequence != expected_sequence`) logged `SEQUENCE_INTEGRITY` and executed `continue` without advancing `expected_sequence`. Diagnosis showed a single dropped event blinded all downstream checks, downgrading subsequent unauthenticated payments from `VIOLATION` to `REVIEW`. In commit `7f02dce`, I resynchronized `expected_sequence = max(expected_sequence, event.sequence + 1)` on forward gaps while still ignoring backward sequences, added three regression tests, and updated the 10 affected sample labels and benchmarks.
