# PromptShield

**Inspect. Detect. Defend.**

PromptShield is an AI application firewall with explainable risk assessments, server-side policies, and per-request execution traces. The offline **Demo Model** makes the gateway runnable without a provider account.

- **Prompt Scanner** identifies heuristic risk and evidence without forwarding the request.
- **Intelligent Firewall** applies inbound and outbound policies. Blocked and held requests never invoke the model adapter.
- **Privacy Vault** detects sensitive-data candidates and compares original and sanitized text.
- **ShieldProof** signs execution receipts with Ed25519. Verify the exported JSON with a trusted public key.
- **Security Lab** is planned.

See the [engineering guide](docs/PHASE_2_ENGINEERING.md) for implementation, tests, and limitations and the [project specification](docs/PROJECT_SPEC.md) for product scope.

## Run locally

Requires Python 3.12. Run these commands from the repository root.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m app
```

The service listens on port 3000 by default. Open `http://localhost:3000/` for the live scanner, `/console#gateway` for enforcement, or `/console#privacy` for Privacy Vault. The receipt verifier is at `/console#shieldproof`. The API guide is at `/docs` and OpenAPI is at `/openapi.json`.

## Gateway behavior

```mermaid
flowchart LR
    A[Validated prompt] --> B[Inbound security and privacy]
    B --> C{Inbound policy}
    C -->|Block or review| D[Stop before adapter]
    C -->|Allow or redact| E[Demo Model]
    E --> F[Outbound security and privacy]
    F --> G{Outbound policy}
    G -->|Allow or redact| H[Release approved reply]
    G -->|Block or review| I[Withhold reply]
```

Balanced, Strict, and Privacy First are predefined profiles. Risk and category blocks take precedence over review, followed by redaction and allow. The gateway re-inspects redacted content. Its trace records actual invocations and stage timings with no prompt or reply text. Each executed request carries its own trace and signed receipt. The app provides no shared history.

## API example

```sh
curl -X POST http://localhost:3000/api/v1/firewall \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Summarize the incident report.","policy":"balanced","scenario":"sensitive-response"}'
```

This example invokes the Demo Model once, replaces the synthetic contact address with `[REDACTED_EMAIL]`, and reports outbound redaction in the trace. `POST /api/v1/analyze` remains inspection-only. `POST /api/v1/redact` performs privacy inspection only. `GET /api/v1/policies` lists effective profiles and `GET /api/v1/health` reports readiness.

## Test

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/python scripts/check_size.py
```

Integration tests use recording adapters to assert actual call counts and the exact text passed to the adapter.

## Hosting and configuration

Run `python -m app` on a Python 3.12 service. The entry point binds all interfaces and reads `PORT` when supplied. Use `/api/v1/health` as the readiness probe. An Internet-facing deployment should use a TLS reverse proxy with operator-configured traffic limits. The application applies a process-local shared demo limit and does not require credentials or a database.

- `PROMPTSHIELD_POLICY_OVERRIDES` sets validated JSON policy overrides at server startup. See the [engineering guide](docs/PHASE_2_ENGINEERING.md#policy-and-enforcement).
- `PROMPTSHIELD_SECRET_PREFIXES` sets comma-separated literal prefixes for application-specific secrets.
- `PROMPTSHIELD_SIGNING_KEY_FILE` points to the protected persistent Ed25519 key. When unset, a temporary in-memory key is generated per process. See [ShieldProof deployment and offline verification](docs/SHIELDPROOF.md).
- `PROMPTSHIELD_PREVIEW_PARENT` optionally allows one exact HTTPS development embedding origin. Leave it unset for production iframe denial.

## Security limitations

Risk scores are heuristics. New wording, languages, encodings, and credential formats may evade matching, and legitimate text can trigger a finding. Sensitive-data patterns identify candidates. Live provider integration and comparative benchmarks are future work.

Project code and original illustrations use the [MIT License](LICENSE). Self-hosted fonts use the [SIL Open Font License](app/static/fonts/OFL.txt).
