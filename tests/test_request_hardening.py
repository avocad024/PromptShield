"""Regression coverage for HTTP trust-boundary safeguards."""
import asyncio

import pytest
from fastapi.testclient import TestClient

from app import main


def test_browser_permissions_are_disabled():
    with TestClient(main.app) as client:
        response = client.get("/api/v1/health")
    assert response.headers["Permissions-Policy"] == "camera=(), microphone=(), geolocation=()"
    assert response.headers["X-Permitted-Cross-Domain-Policies"] == "none"


def test_slow_body_is_rejected_before_application(monkeypatch):
    monkeypatch.setattr(main, "BODY_READ_TIMEOUT_SECONDS", 0.01)
    messages = []

    async def downstream(scope, receive, send):
        pytest.fail("Slow request must not reach the application")

    async def receive():
        await asyncio.sleep(1)
        return {"type": "http.request", "body": b"{}", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http", "method": "POST", "path": "/api/v1/analyze",
        "headers": [(b"content-type", b"application/json")],
    }
    asyncio.run(main.RequestSafeguards(downstream)(scope, receive, send))
    assert messages[0]["status"] == 408
    assert b"body_timeout" in messages[1]["body"]


def test_unexpected_firewall_failure_is_sanitized(monkeypatch):
    async def fail(_payload):
        raise RuntimeError("PRIVATE_INTERNAL_DETAIL")

    monkeypatch.setattr(main.firewall_service, "execute", fail)
    with TestClient(main.app) as client:
        response = client.post("/api/v1/firewall", json={"prompt": "Summarize a note.", "policy": "balanced"})
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "execution_failed"
    assert "PRIVATE_INTERNAL_DETAIL" not in response.text


def test_unexpected_benchmark_failure_is_sanitized(monkeypatch):
    async def fail():
        raise RuntimeError("PRIVATE_INTERNAL_DETAIL")

    monkeypatch.setattr(main, "run_benchmark", fail)
    with TestClient(main.app) as client:
        response = client.post("/api/v1/lab/benchmark", json={})
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "benchmark_failed"
    assert "PRIVATE_INTERNAL_DETAIL" not in response.text
