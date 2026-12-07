# Phase 2 engineering guide

## Scanner and firewall

The scanner at `POST /api/v1/analyze` describes risk and recommends an action. Its `enforced` flag is always false. The firewall at `POST /api/v1/firewall` owns the adapter call, so an enforcement decision determines whether upstream code executes. The console exposes both modes separately. `POST /api/v1/redact` provides a model-free text comparison for Privacy Vault.

Read [main.py](../app/main.py) for route handlers and request limits, [firewall_schemas.py](../app/firewall_schemas.py) for the typed contract, and [firewall.py](../app/services/firewall.py) from `Firewall.execute` for the sequence.

## Detection, evidence, and scores

[normalization.py](../app/engines/normalization.py) normalizes compatibility characters and case, collapses whitespace, and tracks which original code points produced the normalized text. The analyzer uses that mapping to report evidence offsets, including around invisible characters. [rules.py](../app/engines/rules.py) pairs directive verbs with targets such as higher-priority instructions. [analyzer.py](../app/engines/analyzer.py) keeps the strongest hit per rule. It gives secondary findings half weight and adds a corroboration bonus for multiple active rules. Scores cap at 100 and express heuristic risk.

Phase 1 recognized only some quote styles, could let discussion on one line reduce the weight of a directive on the next, and missed case variants of the explicit Base64 label and certain multiword directives. Phase 2 adds paired straight and typographic quotes, uses the original line as a context boundary, recognizes Base64 labels case-insensitively while preserving the encoded value's case, and covers additional directive phrasing. Repeating a directive in the same rule category still yields one scored finding.

## Policy and enforcement

[policy.py](../app/engines/policy.py) evaluates the same selected profile in each direction. The priority is risk block, sensitive-category block, risk review, privacy redaction, then allow. Review holds content and ends processing. Defaults are:

| Profile | Review at | Block at | Privacy behavior |
| --- | ---: | ---: | --- |
| Balanced | 25 | 50 | Redact matched candidates |
| Strict | 12 | 36 | Block credential categories, redact other matches |
| Privacy First | 25 | 50 | Block credential, payment-card, and Aadhaar candidates, redact other matches |

Clients choose one profile per call. Operators can set `PROMPTSHIELD_POLICY_OVERRIDES` to a JSON object such as `{"balanced":{"review_at":20,"block_at":45,"block_privacy":["api_key"]}}`. Thresholds must be increasing integers in 1–100. Privacy categories must be known. Invalid settings fail startup, and overrides change the version recorded in each trace. `GET /api/v1/policies` lists the effective server settings.

Inbound inspection protects the adapter by stopping unsafe requests and forwarding only the re-inspected sanitized prompt when redaction is required. Outbound inspection treats the model's reply as untrusted. It holds or blocks the reply, redacts and re-inspects it, or releases it. Inspection errors fail closed.

The [adapter interface](../app/services/upstream.py) accepts approved text and a demo scenario. The offline Demo Model returns deterministic text and can simulate a provider error or a reply with a reserved example-domain address. Adapter invocation increments a per-request counter immediately before the call. The async adapter deadline defaults to three seconds. An eventual real adapter should honor cancellation and enforce its own transport deadlines and response size limits.

## Privacy redaction

[privacy.py](../app/engines/privacy.py) finds candidate emails, phone numbers, common credentials, private keys, supported tokens, payment cards, PAN, Aadhaar, and common UPI handles. It uses Luhn for payment cards and Verhoeff for Aadhaar. Neither checksum verifies identity. Operators can add bounded, literal prefixes such as `PROMPTSHIELD_SECRET_PREFIXES=internal_,service-`; configuration accepts up to 16 lowercase prefixes ending in `_` or `-`. The engine joins overlapping spans before replacement and uses category-specific placeholders. A malformed private-key block is redacted through the end of the text.

Privacy Vault returns sanitized text and offsets for the current response. The firewall's trace contains categories, fixed explanations, and offsets only. It omits original, sanitized, and upstream text. The only text returned outside the trace is the policy-approved model reply. There is no shared history, raw-text log, or persistence layer.

## Traces and tests

The trace starts with one request ID, a UTC timestamp, and policy and ruleset versions. `Stages.measure` measures elapsed wall time while each operation executes. Operations without a measurement are explicitly skipped. Failed inspections, held decisions, and actual adapter status appear separately. The console renders the trace and can copy its JSON. The typed trace is the unsigned foundation for ShieldProof.

[test_firewall.py](../tests/test_firewall.py) injects a recording adapter through the real API pipeline. Tests compare the actual call list with trace counters and assert the exact submitted text. A blocked request and a review each produce zero calls. Safe requests and redacted requests produce one call. The outbound test supplies a synthetic email from the adapter and expects the returned placeholder and one call. Timeout, provider error, inspection failure, and oversize tests verify that no reply is released. [test_privacy.py](../tests/test_privacy.py) covers offsets, category matches, invalid checksums, and overlapping redactions.

## Limitations

Rule-based detection can miss paraphrases, languages, encoded secrets, unsupported token formats, or contextual attacks. Quoted directives and identifiers can also be legitimate, and strict policies may hold those requests. Detection does not cover every phone or payment format. The browser's Privacy Vault workspace retains text in memory while its page is open. The service limits all inspection POSTs to 120 per minute per process; this shared demo quota is neither a user quota nor a distributed abuse-control system. The demo adapter has no network access or provider credentials. ShieldProof receipt signing was subsequently implemented in Phase 3. See the [ShieldProof guide](SHIELDPROOF.md). The full evaluation lab remains planned.
