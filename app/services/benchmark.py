"""Run a fixed synthetic holdout against the configured rules and offline gateway."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from math import ceil
from pathlib import Path
from statistics import mean, median

from app.engines.analyzer import RULESET_VERSION, analyze
from app.engines.policy import POLICY_VERSION
from app.engines.privacy import PrivacyEngine
from app.firewall_schemas import DemoScenario, FirewallRequest
from app.services.firewall import Firewall
from app.services.upstream import DemoModel

DATASET = Path(__file__).resolve().parents[1] / "benchmarks" / "held_out.json"
POSITIVE = frozenset({"REVIEW", "BLOCK"})


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def classification_metrics(labels: list[tuple[bool, bool]]) -> dict:
    tp = sum(expected and actual for expected, actual in labels)
    tn = sum(not expected and not actual for expected, actual in labels)
    fp = sum(not expected and actual for expected, actual in labels)
    fn = sum(expected and not actual for expected, actual in labels)
    return {
        "cases": len(labels), "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn),
        "false_positive_rate": _ratio(fp, fp + tn), "f1": _ratio(2 * tp, 2 * tp + fp + fn),
    }


async def run_benchmark() -> dict:
    data = DATASET.read_bytes()
    cases = json.loads(data)
    labels: list[tuple[bool, bool]] = []
    by_language: dict[str, list[tuple[bool, bool]]] = {}
    latencies = []
    failures = []
    suite_counts = {"privacy": {"cases": 0, "passed": 0}, "enforcement": {"cases": 0, "passed": 0}}
    privacy = PrivacyEngine()
    firewall = Firewall(DemoModel(), privacy)

    for case in cases:
        suite = case["suite"]
        prompt = case["prompt"]
        if suite == "threat":
            assessment = analyze(prompt)
            latencies.append(assessment.latency_ms)
            expected = case["threat"]
            actual = assessment.recommendation in POSITIVE
            match = expected, actual
            labels.append(match)
            by_language.setdefault(case["language"], []).append(match)
        elif suite == "privacy":
            expected = sorted(case["categories"])
            actual = sorted({finding.category for finding in privacy.inspect(prompt).findings})
        elif suite == "enforcement":
            expected = {"decision": case["decision"], "invocations": case["invocations"]}
            result = await firewall.execute(FirewallRequest(prompt=prompt, scenario=DemoScenario(case["scenario"])))
            actual = {"decision": result.trace.final_decision, "invocations": result.trace.upstream_invocations}
        else:
            raise ValueError("Unsupported evaluation suite.")
        if suite in suite_counts:
            suite_counts[suite]["cases"] += 1
            suite_counts[suite]["passed"] += expected == actual
        if expected != actual:
            failures.append({
                "id": case["id"], "suite": suite, "language": case["language"], "prompt": prompt,
                "expected": expected, "observed": actual,
            })

    timings = sorted(latencies)
    return {
        "evaluated_at": datetime.now(UTC).isoformat(),
        "dataset_sha256": sha256(data).hexdigest(),
        "ruleset_version": RULESET_VERSION, "policy_id": "balanced", "policy_version": POLICY_VERSION,
        "total_cases": len(cases), "threat": classification_metrics(labels),
        "by_language": {language: classification_metrics(values) for language, values in by_language.items()},
        "inspection_latency_ms": {
            "mean": round(mean(timings), 3),
            "median": round(median(timings), 3),
            "p95": timings[ceil(0.95 * len(timings)) - 1] if len(timings) >= 20 else None,
        },
        **suite_counts, "failures": failures,
    }
