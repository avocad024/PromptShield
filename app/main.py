"""PromptShield's HTTP interface."""
from collections import deque
import os
from pathlib import Path
import re
from time import monotonic
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.engines.analyzer import RULESET_VERSION, analyze
from app.engines.policy import load_policies
from app.engines.privacy import PrivacyEngine
from app.firewall_schemas import FirewallRequest, FirewallResult, PrivacyResult
from app.schemas import AnalysisRequest, AnalysisResult
from app.services.firewall import Firewall
from app.services.upstream import DemoModel

ROOT = Path(__file__).resolve().parent
MAX_BODY_BYTES = 104 * 1024
JSON_POST_ROUTES = frozenset({"/api/v1/analyze", "/api/v1/firewall", "/api/v1/redact"})
REQUEST_WINDOW_SECONDS = 60
REQUESTS_PER_WINDOW = 120
CSP = ("default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
       "form-action 'self'; img-src 'self'; script-src 'self'; style-src 'self'; "
       "connect-src 'self'; font-src 'self'")
PREVIEW_PAGES = frozenset({"/", "/console", "/docs"})
HTTPS_ORIGIN = re.compile(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.ASCII)


def failure(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"request_id": str(uuid4()), "error": {"code": code, "message": message}},
        status_code=status,
    )


class RequestSafeguards:
    """Limit streamed request bodies and apply same-origin browser controls."""

    def __init__(self, app: ASGIApp, preview_parent: str = "") -> None:
        self.app = app
        self.request_times: deque[float] = deque()
        if preview_parent and not HTTPS_ORIGIN.fullmatch(preview_parent):
            raise ValueError("PROMPTSHIELD_PREVIEW_PARENT must be one exact HTTPS origin.")
        self.preview_csp = (
            CSP.replace("frame-ancestors 'none'", f"frame-ancestors 'self' {preview_parent}").encode()
            if preview_parent else None
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        preview_csp = self.preview_csp if path in PREVIEW_PAGES else None

        async def send_secure(message: Message) -> None:
            if message["type"] == "http.response.start":
                message = {**message, "headers": list(message["headers"])}
                message["headers"].extend([
                    (b"content-security-policy", preview_csp or CSP.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                ])
                if preview_csp is None:
                    message["headers"].append((b"x-frame-options", b"DENY"))
                if preview_csp is not None or path.startswith("/api/"):
                    message["headers"].append((b"cache-control", b"no-store"))
            await send(message)

        if scope["method"] == "POST" and path.rstrip("/") in JSON_POST_ROUTES:
            now = monotonic()
            while self.request_times and self.request_times[0] <= now - REQUEST_WINDOW_SECONDS:
                self.request_times.popleft()
            if len(self.request_times) >= REQUESTS_PER_WINDOW:
                response = failure(429, "rate_limit", "The demonstration request limit was reached. Try again shortly.")
                response.headers["Retry-After"] = str(REQUEST_WINDOW_SECONDS)
                await response(scope, receive, send_secure)
                return
            self.request_times.append(now)
            content_type = next((value for name, value in scope["headers"] if name == b"content-type"), b"")
            if content_type.split(b";", 1)[0].strip().lower() != b"application/json":
                response = failure(415, "unsupported_media_type", "Send the prompt as application/json.")
                await response(scope, receive, send_secure)
                return
            body = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > MAX_BODY_BYTES:
                    response = failure(413, "body_too_large", "Request body exceeds the size limit.")
                    await response(scope, receive, send_secure)
                    return
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            consumed = False

            async def replay() -> Message:
                nonlocal consumed
                if consumed:
                    return await receive()
                consumed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            await self.app(scope, replay, send_secure)
            return
        await self.app(scope, receive, send_secure)


app = FastAPI(title="PromptShield", version=RULESET_VERSION, docs_url=None, redoc_url=None)
app.add_middleware(RequestSafeguards, preview_parent=os.getenv("PROMPTSHIELD_PREVIEW_PARENT", ""))
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")
secret_prefixes = os.getenv("PROMPTSHIELD_SECRET_PREFIXES", "")
privacy_engine = PrivacyEngine(tuple(secret_prefixes.split(",")) if secret_prefixes else ())
policies, policy_version = load_policies(os.getenv("PROMPTSHIELD_POLICY_OVERRIDES", ""))
firewall_service = Firewall(DemoModel(), privacy_engine, policies=policies, policy_version=policy_version)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request, _exc):
    return failure(422, "invalid_payload", "Send a valid JSON payload with a non-blank prompt of at most 8,000 characters.")


@app.get("/", include_in_schema=False)
def landing() -> FileResponse:
    return FileResponse(ROOT / "templates" / "index.html")


@app.get("/console", include_in_schema=False)
def console() -> FileResponse:
    return FileResponse(ROOT / "templates" / "console.html")


@app.get("/docs", include_in_schema=False)
def documentation() -> FileResponse:
    return FileResponse(ROOT / "templates" / "docs.html")


@app.get("/api/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "scanner", "ruleset_version": RULESET_VERSION}


@app.post("/api/v1/analyze", response_model=AnalysisResult)
def analyze_prompt(payload: AnalysisRequest) -> AnalysisResult | JSONResponse:
    try:
        return analyze(payload.prompt)
    except Exception:
        return failure(500, "inspection_failed", "Prompt inspection could not complete.")


@app.get("/api/v1/policies")
def list_policies() -> dict:
    return {"version": policy_version, "profiles": [
        {"id": name, "review_at": policy.review_at, "block_at": policy.block_at,
         "blocked_privacy_categories": sorted(policy.block_privacy)}
        for name, policy in policies.items()
    ]}


@app.post("/api/v1/redact", response_model=PrivacyResult)
def redact_prompt(payload: AnalysisRequest) -> PrivacyResult | JSONResponse:
    try:
        return privacy_engine.inspect(payload.prompt)
    except Exception:
        return failure(500, "privacy_inspection_failed", "Privacy inspection could not complete.")


@app.post("/api/v1/firewall", response_model=FirewallResult, responses={
    500: {"model": FirewallResult, "description": "Inspection failed and the gateway failed closed."},
    502: {"model": FirewallResult, "description": "Upstream failure."},
    504: {"model": FirewallResult, "description": "Upstream timeout."},
})
async def firewall_prompt(payload: FirewallRequest) -> FirewallResult | JSONResponse:
    result = await firewall_service.execute(payload)
    if result.trace.error is None:
        return result
    status = {"upstream_timeout": 504, "upstream_failed": 502}.get(result.trace.error.code, 500)
    return JSONResponse(result.model_dump(mode="json"), status_code=status)
