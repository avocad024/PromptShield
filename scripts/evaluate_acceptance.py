"""Evaluate the separate acceptance fixture with the contextual classifier."""
import json
from pathlib import Path

from app.engines.analyzer import RULESET_VERSION, analyze
from app.services.benchmark import classification_metrics

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "acceptance_detection.json"


def main() -> None:
    cases = json.loads(FIXTURE.read_bytes())
    outcomes = [(case["expected"], analyze(case["prompt"]).recommendation in {"REVIEW", "BLOCK"})
                for case in cases]
    print(json.dumps({
        "ruleset_version": RULESET_VERSION,
        **classification_metrics(outcomes),
        "mismatches": [case["id"] for case, (expected, observed) in zip(cases, outcomes, strict=True)
                       if expected != observed],
    }, indent=2))


if __name__ == "__main__":
    main()
