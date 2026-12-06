import argparse
import json

from collections import Counter
from urllib.request import Request, urlopen

from voicesentinel.synthetic import generate_calls


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=120)
    parser.add_argument("--seed", type=int, default=42)

    args = parser.parse_args()
    counts = Counter()

    for call in generate_calls(args.count, args.seed):
        payload = json.dumps({
            "events": [
                event.model_dump()
                for event in call.events
            ]
        }).encode()

        request = Request(
            "http://127.0.0.1:8000/audit",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        with urlopen(request, timeout=30) as response:
            result = json.load(response)

        counts[result["status"]] += 1

    print("Submitted calls:", sum(counts.values()))
    print("Audit decisions:", dict(counts))

    with urlopen(
        "http://127.0.0.1:8000/summary",
        timeout=30,
    ) as response:
        print("Database summary:", json.load(response))


if __name__ == "__main__":
    main()
