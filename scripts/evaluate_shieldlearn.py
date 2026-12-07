"""Reproduce the ShieldLearn before-and-after holdout in a fresh temporary store."""
import json
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from app.engines.learning import eligible_features
from app.engines.privacy import PrivacyEngine
from app.services.benchmark import classification_metrics
from app.services.learning_store import LearningStore
from app.services.shieldlearn import ShieldLearn

FIXTURE = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "shieldlearn.json"


def measure(session, examples):
    scores = [session.inspect(prompt) for _, prompt in examples]
    durations = []
    for _ in range(30):
        for _, prompt in examples:
            started = perf_counter_ns()
            session.inspect(prompt)
            durations.append((perf_counter_ns() - started) / 1_000_000)
    return {
        "version": session.version,
        "threat": classification_metrics([
            (expected, actual.recommendation in {"REVIEW", "BLOCK"})
            for (expected, _), actual in zip(examples, scores, strict=True)
        ]),
        "mean_inspection_ms": round(mean(durations), 3),
        "cases": [
            {"index": index, "threat": expected, "recommendation": result.recommendation}
            for index, ((expected, _), result) in enumerate(zip(examples, scores, strict=True), start=1)
        ],
    }


def main():
    fixtures = json.loads(FIXTURE.read_bytes())
    privacy = PrivacyEngine()
    training = {eligible_features(prompt, privacy) for _, prompt in fixtures["training"]}
    holdout = {eligible_features(prompt, privacy) for _, prompt in fixtures["holdout"]}
    if training & holdout:
        raise ValueError("Training and evaluation feature vectors overlap.")
    with TemporaryDirectory(prefix="shieldlearn-eval-") as directory:
        store = LearningStore(Path(directory))
        engine = ShieldLearn(store, privacy)
        before = measure(engine.capture(), fixtures["holdout"])
        store.activate(tuple((label, eligible_features(prompt, privacy)) for label, prompt in fixtures["training"]))
        after = measure(engine.capture(), fixtures["holdout"])
    print(json.dumps({
        "training_cases": len(training), "before": before, "after": after,
        "added_mean_ms": round(after["mean_inspection_ms"] - before["mean_inspection_ms"], 3),
    }, indent=2))


if __name__ == "__main__":
    main()
