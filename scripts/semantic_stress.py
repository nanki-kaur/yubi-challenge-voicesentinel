import json

from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from voicesentinel.semantic import SemanticDetector


detector = SemanticDetector("data/semantic-training.json")

rows = json.loads(
    Path("data/semantic-stress.json").read_text()
)

expected = [label for label, _ in rows]

scores = detector.score_many([
    text for _, text in rows
])

predicted = [
    int(score >= detector.threshold)
    for score in scores
]

errors = [
    {
        "text": text,
        "expected": label,
        "predicted": prediction,
        "score": score,
    }
    for (label, text), prediction, score
    in zip(rows, predicted, scores)
    if label != prediction
]

report = {
    "examples": len(rows),
    "threshold": detector.threshold,
    "accuracy": accuracy_score(expected, predicted),
    "precision": precision_score(
        expected, predicted, zero_division=0
    ),
    "recall": recall_score(
        expected, predicted, zero_division=0
    ),
    "f1": f1_score(
        expected, predicted, zero_division=0
    ),
    "confusion_matrix": confusion_matrix(
        expected, predicted, labels=[0, 1]
    ).tolist(),
    "errors": errors,
}

Path("reports/semantic-stress.json").write_text(
    json.dumps(report, indent=2) + "\n"
)

print(json.dumps(report, indent=2))
