"""PromptShield's HTTP interface."""
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.engines.analyzer import RULESET_VERSION, analyze
from app.schemas import AnalysisRequest, AnalysisResult

ROOT = Path(__file__).resolve().parent
MAX_BODY_BYTES = 104 * 1024
CSP = ("default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
       "form-action 'self'; img-src 'self'; script-src 'self'; style-src 'self'; "
       "connect-src 'self'; font-src 'self'")


def failure(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"request_id": str(uuid4()), "error": {"code": code, "message": message}},
        status_code=status,
    )


class RequestSafeguards:
    """Limit streamed request bodies and apply same-origin browser controls."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]

        async def send_secure(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"].extend([
                    (b"content-security-policy", CSP.encode()),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                ])
                if path.startswith("/api/"):
                    message["headers"].append((b"cache-control", b"no-store"))
            await send(message)

        if scope["method"] == "POST" and path.rstrip("/") == "/api/v1/analyze":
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
app.add_middleware(RequestSafeguards)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


@app.exception_handler(RequestValidationError)
async def invalid_request(_request, _exc):
    return failure(422, "invalid_payload", "Send a non-blank prompt of at most 8,000 characters.")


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
