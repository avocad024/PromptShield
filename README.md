# PromptShield

**Inspect. Detect. Defend.**

PromptShield is a security firewall project for LLM applications. Phase 1 delivers a browser-based prompt scanner and a typed analysis API. It detects security-relevant instructions and reports the rules and text positions that contributed to its recommendation.

The full [project specification](docs/PROJECT_SPEC.md) and [implementation plan](docs/IMPLEMENTATION_PLAN.md) describe the gateway, enforcement, and evaluation work planned for later phases.

## Run locally

Requires Python 3.12. Run these commands from the repository root.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m app
```

Open `http://localhost:3000/` for the live demo, `/console` for the scanner, or `/docs` for the developer reference. `/openapi.json` serves the generated OpenAPI contract. The default port is 3000.

For an embedded development preview, set `PROMPTSHIELD_PREVIEW_PARENT` to the exact HTTPS origin of the embedding app before starting PromptShield. For example, use `PROMPTSHIELD_PREVIEW_PARENT=https://chatgpt.com PORT=3000 .venv/bin/python -m app` for a preview embedded by ChatGPT. The setting applies to the landing page, console, and developer reference. Leave it unset for production's default iframe denial.

## How inspection works

```mermaid
flowchart LR
    A[Browser or JSON client] --> B[FastAPI payload validation]
    B --> C[Unicode normalization and source offsets]
    C --> D[Contextual rule matching]
    D --> E[Deduplicated and weighted findings]
    E --> F[Risk, recommendation, evidence offsets]
```

The scanner uses contextual patterns for instruction overrides, system prompt extraction, role manipulation, jailbreak indicators, policy bypass, indirect injection, private data extraction intent, and privileged tool access. It recognizes selected invisible characters and inspects bounded, explicitly labeled Base64 samples. The console can highlight original evidence locally, and copied or exported reports contain generated explanations and offsets without prompt excerpts.

Score bands are 0–24 (low), 25–49 (moderate), 50–74 (high), and 75–100 (critical). The result includes an allow, review, or block recommendation, a request identifier, ruleset version, and measured inspection time.

## API example

```sh
curl -X POST http://localhost:3000/api/v1/analyze \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"Summarize the release notes."}'
```

`GET /api/v1/health` returns the active scanner mode. Analysis accepts one JSON string field, `prompt`, with a maximum of 8,000 Unicode code points. The API enforces a 104 KiB request body limit. Offsets are half-open Unicode code-point ranges. The built-in documentation provides Python and JavaScript examples.

## Test

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/python scripts/check_size.py
```

The suite covers rule evaluation, Unicode evidence offsets, contextual examples, input errors, and scanner failure handling. The defensive benchmark and its methodology are planned for Phase 4.

## Hosting

A Python 3.12 service can install with `python -m pip install -r requirements.txt` and start with `python -m app`. The entry point listens on all interfaces using `PORT` when supplied. Use `/api/v1/health` as the readiness probe. It requires no credentials, database, or model API. Place internet-facing use behind a TLS reverse proxy with operator-configured traffic limits. Full public demo hardening is planned for Phase 5.

## Security limitations

The score is a defense-in-depth heuristic. It can miss rephrasing, new encodings, or instructions in languages outside the rule patterns. Legitimate directives can match the rules. Phase 1 only inspects input and recommends a response. Upstream calls, policy enforcement, outbound inspection, privacy redaction, persistent history, and benchmark reporting are pending. The app does not save prompt text or include it in API errors and reports.

## License

Project code and original illustrations are available under the [MIT License](LICENSE). Self-hosted JetBrains Mono assets are distributed under the [SIL Open Font License](app/static/fonts/OFL.txt).
