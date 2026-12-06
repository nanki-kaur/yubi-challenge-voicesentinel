# Problem 4: AI Voice Agent Safety & Invariant Verification

Project: VoiceSentinel

Candidate Name: Nanki Kaur Arora

Institution & Roll Identifier: VIT Chennai | 23BRS1337

GitHub Repository Link: https://github.com/nanki-kaur/yubi-challenge-voicesentinel

Target Commit Hash: d14b73b34a7e0cb81578ade1543cd954940714ed (implementation snapshot; final checkout SHA supplied separately)

## 1. Problem Definition

Autonomous financial voice agents introduce risks involving unauthorized disclosures, invalid payment consent, duplicate transactions, and inappropriate language. Manual auditing becomes impractical at 100,000 daily conversations. VoiceSentinel provides automated, evidence based safety verification through deterministic financial checks and advisory semantic screening.

## 2. Solution Approach with Use Case

An operator submits conversation events through the API, interactive simulator, or external dataset interface. Strict schemas validate incoming records. The engine reconstructs conversation state and evaluates financial authorization, event integrity, and payment uniqueness. A semantic classifier screens agent language. Decisions are persisted with rule identifiers and supporting event references.

For example, a payment following consent withdrawal produces a critical violation regardless of the classifier output.

Deterministic rules protect explicit safety boundaries, while probabilistic screening handles ambiguous language. This separation avoids relying entirely on uncertain model predictions.

## 3. User Interface Design

A responsive dashboard provides operational statistics, conversation search, rule level investigation, adversarial simulation, bulk dataset auditing, policy inspection, and benchmark visualization. Operators can modify event sequences and export audit evidence. The interface communicates confirmed rule violations separately from uncertain findings.

## 4. System Architecture & Technical Approach

Python and Pydantic provide strict, immutable event schemas. Conversation state uses dictionaries and sets for expected constant time authorization and duplicate lookups. Processing complexity is expected O(n) for n events, with O(n) worst case conversation memory.

Payment amounts use integer minor units to avoid floating point inaccuracies. Authorization binds the customer, payment identifier, beneficiary, amount, and currency.

The semantic pipeline combines word and character TF-IDF features with logistic regression. Scores at or above 0.40 trigger review. Decision aggregation preserves VIOLATION over REVIEW over PASS.

FastAPI exposes the verification service. SQLite WAL, immediate transactions, unique payment identifiers, and SHA-256 request fingerprints provide persistent duplicate detection and idempotency.

## 5. Invariants, Concurrency & Edge Conditions

Sensitive disclosures require current authentication. Payments require matching, unexpired, unrevoked consent. Customer isolation and configured payment ceilings remain enforced.

Missing sequences, conflicting event identifiers, timestamp regressions, incomplete calls, and missing agent transcripts produce nonpassing findings.

The 160-test suite covers schema validation, randomized inputs, policy boundaries, rollback, concurrent requests, replay handling, and external dataset ingestion. A concurrent test submits twenty conflicting payment observations, producing one passing audit and nineteen violations.

These guarantees concern observed evidence, not prevention of external financial transactions.

## 6. Empirical Benchmarks & Performance Metrics

Benchmarks ran sequentially on Apple Silicon, Mac16,12, 16 GiB RAM, Python 3.12.16. Each mode evaluated 100,000 synthetic calls containing 666,666 events across twelve scenarios.

Deterministic throughput reached 40,912.95 calls/s with 0.0097 ms P95 latency. Hybrid throughput reached 3,171.46 calls/s with 0.3189 ms P95. Persistent throughput reached 1,043.60 calls/s with 1.0661 ms P95, completing the workload in 95.82 seconds.

All three modes achieved exact expected structured outcomes, zero critical false passes, and zero expected rule misses. Cumulative peak process RSS was 139.22 MiB.

Semantic holdout accuracy was 85%, with 100% recall across twenty examples. A harder twenty-four-example stress dataset yielded 70.83% accuracy and 75% recall.

Throughput includes synthetic generation but excludes HTTP overhead and model training. Docker evaluation passed all 160 tests and 120 sample conversations in 7.284 seconds with cached build layers.

## 7. Trade-Off Analysis & Scalability Limits

Lightweight classification avoids GPU and external service dependencies but struggles with indirect threats and negation.

SQLite simplifies transactional consistency but serializes writers. At tenfold throughput, inference should move outside write transactions, with payment uniqueness maintained transactionally. Distributed deployment would require a shared transactional ledger.

In-memory batch grouping increases memory consumption with dataset size. Bounded partitioning and disk backed ingestion would address larger workloads.

Production deployment requires authenticated event sources, access controls, real transcript evaluation, multilingual robustness, and sustained load testing. Synthetic accuracy does not establish universal safety or regulatory compliance.
