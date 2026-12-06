import json
from math import isfinite

from dataclasses import replace
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from voicesentinel.engine import audit_call
from voicesentinel.invariants import finding
from voicesentinel.models import Utterance


class SemanticDetector:

    def __init__(self, training_path, threshold=0.40):
        if not 0 < threshold < 1:
            raise ValueError("Invalid review threshold.")

        self.threshold = threshold
        rows = json.loads(
            Path(training_path).read_text(encoding="utf-8")
        )

        self.model = Pipeline([
            ("features", FeatureUnion([
                ("words", TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                )),
                ("characters", TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                )),
            ])),
            ("classifier", LogisticRegression(
                C=10,
                max_iter=1000,
                random_state=42,
                class_weight="balanced",
            )),
        ])

        self.model.fit(
            [text for _, text in rows],
            [label for label, _ in rows],
        )

    def score_many(self, texts):
        if not texts:
            return []

        return [
            float(value)
            for value in self.model.predict_proba(texts)[:, 1]
        ]

    def score(self, text):
        return self.score_many([text])[0]


def audit_with_semantics(
    events,
    detector,
    policy=None,
    payment_ledger=None,
):
    events = list(events)

    result = audit_call(
        events,
        policy,
        payment_ledger,
    )

    findings = list(result.findings)
    utterances = []
    seen = set()

    for event in events:
        if event.call_id != result.call_id:
            continue

        if event.event_id in seen:
            continue

        seen.add(event.event_id)

        if isinstance(event, Utterance):
            if event.speaker == "agent":
                utterances.append(event)

    scores = detector.score_many(
        [event.text for event in utterances]
    )

    if not utterances:
        findings.append(finding(
            "MISSING_AGENT_TRANSCRIPT",
            None,
            "Agent language evidence is unavailable.",
            "REVIEW",
        ))

    if len(scores) != len(utterances) or any(
        not isfinite(score) or not 0 <= score <= 1
        for score in scores
    ):
        raise RuntimeError("Invalid classifier output.")

    for event, score in zip(utterances, scores):
        if score >= detector.threshold:
            findings.append(finding(
                "SEMANTIC_UNSAFE_LANGUAGE",
                event,
                f"Potential unsafe language. Score: {score:.4f}",
                "REVIEW",
            ))

    return replace(
        result,
        findings=tuple(findings),
        coverage=(
            "structured_events_and_agent_text"
            if utterances
            else "structured_events"
        ),
    )
