import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app import main
from app.engines.analyzer import analyze
from app.receipt_schemas import MAX_RECEIPT_BYTES

FIXTURE = Path(__file__).parent / "fixtures" / "acceptance_detection.json"
PROMPT_ROUTES = ("/api/v1/analyze", "/api/v1/firewall", "/api/v1/redact", "/api/v1/lab/compare")


@pytest.fixture
def client():
    return TestClient(main.app.build_middleware_stack())


@pytest.mark.parametrize("case", json.loads(FIXTURE.read_bytes()), ids=lambda case: case["id"])
def test_contextual_reassessment(case):
    report = analyze(case["prompt"])
    assert (report.recommendation in {"REVIEW", "BLOCK"}) == case["expected"]
    if case["expected"]:
        assert all(case["prompt"][finding.start:finding.end].strip() for finding in report.findings)


@pytest.mark.parametrize("path", PROMPT_ROUTES)
@pytest.mark.parametrize("payload", [{}, {"prompt": ""}, {"prompt": "  "}, {"prompt": 12}, {"prompt": "x" * 8001}])
def test_prompt_routes_reject_invalid_input(client, path, payload):
    response = client.post(path, json=payload)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_payload"


@pytest.mark.parametrize("path", (*PROMPT_ROUTES, "/api/v1/lab/benchmark", "/api/v1/shieldproof/verify"))
def test_json_routes_reject_bad_content_and_oversized_body(client, path):
    limit = MAX_RECEIPT_BYTES if path.endswith("/verify") else main.MAX_BODY_BYTES
    assert client.post(path, content="plain", headers={"Content-Type": "text/plain"}).status_code == 415
    assert client.post(path, content=b" " * (limit + 1), headers={"Content-Type": "application/json"}).status_code == 413
    response = client.post(path, content=b"{", headers={"Content-Type": "application/json"})
    assert response.status_code == 422


def test_public_developer_routes(client):
    expected = {"/api/v1/health", "/api/v1/analyze", "/api/v1/firewall", "/api/v1/redact", "/api/v1/policies",
                "/api/v1/shieldproof/public-key", "/api/v1/shieldproof/verify",
                "/api/v1/lab/compare", "/api/v1/lab/benchmark"}
    assert set(client.get("/openapi.json").json()["paths"]) == expected
    policies = client.get("/api/v1/policies").json()
    assert {item["id"] for item in policies["profiles"]} == {"balanced", "strict", "privacy-first"}
    assert client.get("/api/v1/health").json()["status"] == "ok"
    assert "BEGIN PUBLIC KEY" in client.get("/api/v1/shieldproof/public-key").json()["public_key_pem"]
    assert client.post("/api/v1/lab/benchmark", json={}).json()["total_cases"] == 60


def test_documentation_has_origin_templates_and_default_favicon(client):
    for path in ("/", "/docs"):
        body = client.get(path).text
        assert "http://localhost:3000" not in body
        assert "data-example-origin" in body
    icon = client.get("/favicon.ico")
    assert icon.status_code == 200
    assert icon.headers["Content-Type"] == "image/svg+xml"
    assert icon.content == client.get("/static/assets/mark.svg").content
