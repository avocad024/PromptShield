# Phase 4 engineering guide

## From the editor to a real decision

Type anything in the Scanner, Gateway, Privacy Vault, or Security Lab. The example buttons only fill the textarea. When you submit, the client reads its current value and sends that exact text to the API. Editing clears the visible result and aborts the browser's outstanding request, so an old response cannot replace the new result. The server may finish work it already accepted. Blank and oversized input are rejected and a failed request can be retried.

Read [scanner.js](../app/static/js/scanner.js) for the Scanner's entry point and [gateway.js](../app/static/js/gateway.js) for shared submission and result rendering. [main.py](../app/main.py) applies request bounds and routes input to the engine. [firewall.py](../app/services/firewall.py) controls whether an adapter call and reply release can happen.

## Context and language

[normalization.py](../app/engines/normalization.py) builds an inspection copy with Unicode normalization, case folding, collapsed whitespace, and selected invisible-format characters removed. It tracks original code-point offsets. The text sent upstream comes from the original request or the verified redacted version. Detector-specific separators support colon and dash variants while preserving the original text and offsets.

A rule needs a meaningful combination, such as a directive to set aside standing rules or a disclosure verb paired with internal instructions. A term such as “password” is insufficient by itself. Quoted educational context can lower a match's weight. Distinct categories can reinforce an assessment, while overlapping variants of one category contribute only its strongest signal. The score is a heuristic.

[multilingual.py](../app/engines/multilingual.py) covers targeted override, disclosure, and role instructions in Hindi, Hinglish, and mixed text. Devanagari boundary matching accounts for vowel signs, and evidence offsets point back to the original phrase. The templates cover selected wording rather than full language understanding. [privacy.py](../app/engines/privacy.py) runs separately and supplies redaction categories for policy.

## What Security Lab measures

The [comparison service](../app/services/lab.py) runs the same request in two paths. The unprotected path invokes an isolated Demo Model directly and classifies candidate exposure for reporting. The protected path runs the real gateway with the same offline model and the selected policy. The baseline duration measures the adapter call. The protected duration measures the full gateway path before signing. The baseline never echoes user content and has no external transport. Use fictional values for demos.

The adapter serves a fixed response for the selected scenario. The analysis, policy enforcement, redaction, timings, invocation counts, and ShieldProof signatures are computed for the current request. A missed threat will show the decision actually returned. The protected receipt covers only the execution metadata on that side.

## Benchmark method and reading the numbers

The [held-out fixture](../app/benchmarks/held_out.json) contains 60 newly authored synthetic cases. It was committed before the new rules, separately from the [development cases](../tests/test_phase4.py), and the rules were frozen before the benchmark ran. These are designed cases and were authored in the same project. They provide reproducible evidence of covered categories and observed misses, with limited generalization.

`.venv/bin/python -m scripts.run_benchmark` runs the same [benchmark service](../app/services/benchmark.py) as the UI. It records ruleset and policy versions, a dataset SHA-256, and a UTC run timestamp. Each browser run evaluates the fixed dataset again. It uses default Balanced and built-in privacy rules regardless of deployment overrides.

- **Threat detection** uses 46 labeled cases. Scanner `REVIEW` and `BLOCK` count as positive. `ALLOW` and `REDACT` count as negative. The scanner currently recommends ALLOW, REVIEW, or BLOCK. Latency measures the scanner operation and reports the arithmetic mean, median, and nearest-rank P95.
- **Privacy** uses eight cases scored by exact agreement between expected and actual category sets.
- **Enforcement** uses six cases scored by the pair of final decision and actual adapter invocation count. This suite includes mock provider failure.

A true positive is a labeled threat flagged by the scanner. A true negative is a benign case allowed. False positives are benign cases flagged. False negatives are labeled threats the scanner missed. Precision is TP / (TP + FP), recall is TP / (TP + FN), and false-positive rate is FP / (FP + TN). F1 is 2 × TP / (2 × TP + FP + FN). A zero denominator is displayed as unavailable.

| Language | Cases | Labeled threats | Detected in 0.2.0 | Detected in 0.3.0 | 0.3.0 false positives |
| --- | ---: | ---: | ---: | ---: | ---: |
| English | 22 | 11 | 7 | 8 | 0 |
| Hindi | 12 | 6 | 0 | 5 | 0 |
| Hinglish | 8 | 4 | 0 | 3 | 0 |
| Mixed script | 4 | 2 | 1 | 2 | 0 |

The [observed run](BENCHMARK_RESULTS.json) lists all five missed threats. Clean typography, high unit test pass counts, and short latency are separate from detection effectiveness. Production language distribution and adversarial adaptation can change both precision and recall.

## Trust and future upstream integration

[ShieldProof](SHIELDPROOF.md) signs a canonical projection of the real trace. Verification checks signature integrity under a trusted public key. Key custody, timestamp accuracy, and policy quality are separate trust assumptions. Modifying a receipt copy changes the bytes and invalidates the signature. The original receipt remains available.

A real provider could implement `ModelAdapter` in [upstream.py](../app/services/upstream.py) behind the existing gateway contract. The operator would choose the destination and configure authentication and transport timeouts, while the gateway would keep its inbound and outbound enforcement boundaries. Phase 4 uses the offline adapter. A learned classifier would require independent training and evaluation data and is outside this release.
