# PromptShield

**Protect. Prove. Measure. Adapt.**

An AI application can pass untrusted text from support chats, documents, or tools straight to a language model. The model might interpret that text as instructions or return contact details that should stay private. PromptShield sits on both sides of the model call so developers can enforce a policy, see the evidence, and verify a signed record of what happened.

A support team can send a customer's message through the gateway, hold suspicious requests, redact an email before forwarding, and check the reply again before release. The offline demo runs the same security pipeline around an adapter with fixed fictional responses.

## What ships

| Capability | What you can do |
| --- | --- |
| **Prompt Scanner** | Type any text and inspect the score, rule explanations, and highlighted evidence. |
| **Intelligent Firewall** | Enforce Balanced, Strict, or Privacy First policy before and after the model call. |
| **Privacy Vault** | Inspect and redact common sensitive formats, including supported Indian PAN, Aadhaar, and UPI candidates. |
| **ShieldProof** | Download an Ed25519-signed execution receipt and verify it with a trusted public key. |
| **ShieldLearn** | Use approved text-pattern similarity to flag related unseen prompts for review. |
| **Security Lab** | Enter custom text, compare two actual offline paths, and run a fixed held-out benchmark. |

Targeted rules cover English, Hindi in Devanagari, Hinglish in Latin script, and mixed-script examples. Privacy findings are evaluated separately from threat intent. ShieldProof receipts contain sanitized execution metadata, including the actual invocation count and measured stage durations.

```mermaid
flowchart LR
    A[Application request] --> B[Inbound threat and privacy inspection]
    B --> C{Inbound policy}
    C -->|Block or review| R[Signed execution receipt]
    C -->|Allow or redact| D[Model adapter]
    D --> E[Outbound threat and privacy inspection]
    E --> F{Outbound policy}
    F -->|Allow or redact| G[Released reply]
    F -->|Block or review| R
    G --> R
```

**Stack.** Python 3.12, FastAPI, Pydantic, Uvicorn, Cryptography, and vanilla HTML, CSS, and JavaScript. The demo uses no database, GPU, account, or paid API.

## Verified benchmark

Ruleset `0.3.0` evaluated **60 held-out synthetic cases** on 7 December 2026 at 13:40 IST. These results describe the fixed fixture, not general security effectiveness.

| Suite | Result |
| --- | --- |
| Threat detection (46) | 18 true positives, 23 true negatives, 0 false positives, 5 false negatives |
| Threat metrics | 100% precision, 78.3% recall, 0% false-positive rate, 87.8% F1 |
| Threat inspection latency | 0.078 ms mean, 0.041 ms median, 0.164 ms nearest-rank P95 on the test machine |
| Privacy (8) | 8 exact category matches |
| Enforcement (6) | 6 expected decisions and adapter call counts |

The earlier ruleset `0.2.0` detected 8 of 23 labeled threats on the same fixture. The new ruleset detected 18 of 23. The [measured result](docs/BENCHMARK_RESULTS.json) includes misses and language breakdowns. Run `.venv/bin/python -m scripts.run_benchmark` to reproduce the evaluation. The [engineering guide](docs/PHASE_4_ENGINEERING.md) describes labels, metrics, and limitations.

## ShieldLearn evaluation

A separate 12-case synthetic holdout detected 0 of 6 threats with empty memory and 5 of 6 after approving four distinct examples. Neither run flagged the six benign examples. Mean inspection time rose from 0.051 ms to 0.304 ms on the measured run. This evaluates related text patterns. The original Phase 4 benchmark above remains a fixed contextual baseline.

Run `.venv/bin/python -m scripts.evaluate_shieldlearn` to reproduce the result in a temporary store. The [ShieldLearn guide](docs/ADAPTIVE_INTELLIGENCE.md) explains how to approve examples through the operator CLI, roll back a snapshot, and verify a receipt.

## Run locally

From the repository root with Python 3.12:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m app
```

The app binds to `0.0.0.0:3000` by default. Open `http://localhost:3000/` for the landing page, `/console#gateway` for enforcement, `/console#lab` for Security Lab, or `/docs` for the developer reference. `/openapi.json` serves the generated API schema.

## Developer integration

```sh
curl -fsS http://localhost:3000/api/v1/firewall \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Summarize a fictional support ticket.","policy":"balanced","scenario":"sensitive-response"}'
```

The response includes `trace.final_decision`, `trace.upstream_invocations`, the released `response` if policy permits it, and the signed `receipt`. This example exercises outbound redaction of a fictional email. The inspection-only endpoint is `POST /api/v1/analyze`.

```sh
.venv/bin/python -m scripts.firewall_client \
  --policy balanced --receipt receipt.json "Draft a response to a fictional support ticket."
.venv/bin/python -m scripts.verify_receipt receipt.json --public-key trusted-public-key.pem
```

Download the public key through ShieldProof or obtain it from your deployment operator. The [ShieldProof guide](docs/SHIELDPROOF.md) explains how to verify its fingerprint and preserve verification across signing-key rotations.

## Deploy

The [Render Blueprint](render.yaml) is configured for Python **3.12.14**, as pinned in [.python-version](.python-version).

| Setting | Value |
| --- | --- |
| Build command | `python -m pip install -r requirements.txt` |
| Start command | `python -m app` |
| Binding | `0.0.0.0` and host-supplied `PORT` |
| Health check | `/api/v1/health` |
| Required credentials | None for the offline demo |

The default demo generates an ephemeral signing key per process. Restarting rotates that key. For persistent receipts, configure `PROMPTSHIELD_SIGNING_KEY_FILE` with a protected Ed25519 private key file. [Deployment and key setup](docs/DEPLOYMENT.md) covers Render and smoke checks.

## Tests and presentation

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/python scripts/check_size.py
```

- [Three-minute demo](docs/DEMO_SCRIPT.md)
- [Judges’ technical questions](docs/JUDGES_QA.md)
- [Engineering guide and evaluation methodology](docs/PHASE_4_ENGINEERING.md)

## Limits

Risk scores are heuristic. New phrasing, unsupported formats, and language variations can evade matching, and legitimate text can trigger a rule. Privacy patterns identify candidates and checksums validate format only. The template-based adapter runs offline and supplies fictional responses. A valid receipt authenticates its contents under a trusted signing key. The signer, policy, and clock still require operational trust.

Project code and original illustrations use the [MIT License](LICENSE). Self-hosted fonts use the [SIL Open Font License](app/static/fonts/OFL.txt).
