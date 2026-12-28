"""Local FastAPI service for the browser interface."""

from __future__ import annotations

import hmac
import json
import secrets
import socket
import threading
import time
import webbrowser
from collections import deque
from http.cookies import CookieError, SimpleCookie
from pathlib import Path
from typing import Callable

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse

from repoguard.reference.store import status as reference_status
from repoguard.report.text import clean, view
from repoguard.retrieve.policy import Cancelled, RetrievalError, parse_target
from repoguard.session import inspect_url

HOST = "127.0.0.1"
HERE = Path(__file__).parent
COOKIE = "repoguard_session"
SECRET_HEADER = "x-repoguard-secret"
MAX_BODY = 8 * 1024
RATE_LIMIT = 180  # API requests per minute
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
STATIC = {"styles.css": "text/css", "app.js": "text/javascript"}


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status, headers=SECURITY_HEADERS)


class Job:
    """The one inspection that may run at a time."""

    def __init__(self, inspector: Callable):
        self._inspector = inspector
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._state: dict = {"state": "idle"}

    def start(self, url: str) -> bool:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return False
            self._cancel = threading.Event()
            self._state = {"state": "running", "message": "Starting"}
            self._thread = threading.Thread(target=self._run, args=(url, self._cancel), daemon=True)
            self._thread.start()
            return True

    def _set(self, **state) -> None:
        with self._lock:
            self._state = state

    def _progress(self, message: str) -> None:
        with self._lock:
            if self._state.get("state") == "running":
                self._state = {"state": "running", "message": message}

    def _run(self, url: str, cancel: threading.Event) -> None:
        try:
            report = self._inspector(url, cancel=cancel, on_progress=self._progress)
            self._set(state="done", report=view(report))
        except Cancelled:
            self._set(state="cancelled", message="Inspection cancelled.")
        except RetrievalError as exc:
            self._set(state="error", message=clean(exc))
        except Exception as exc:
            self._set(state="error", message=f"RepoGuard ran into an unexpected problem ({type(exc).__name__}).")

    def status(self) -> dict:
        with self._lock:
            return dict(self._state)

    def cancel(self) -> None:
        with self._lock:
            self._cancel.set()
            if self._state.get("state") == "running":
                self._state = {"state": "cancelling", "message": "Cancelling"}

    def shutdown(self, timeout: float = 30) -> None:
        self.cancel()
        if self._thread:
            self._thread.join(timeout)


class Guard:
    """ASGI middleware that checks every request before it reaches a route."""

    def __init__(self, app, port: int, secret: str, cookie: str):
        self.app = app
        self.host = f"{HOST}:{port}"
        self.origin = f"http://{self.host}"
        self.secret = secret
        self.cookie = cookie
        self.recent: deque[float] = deque()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers: dict[str, str] = {}
        for key, value in scope["headers"]:
            name = key.decode("latin-1").lower()
            if name in headers and name in {"host", "origin", "content-length", "content-type", SECRET_HEADER}:
                return await _error(400, "Invalid request.")(scope, receive, send)
            headers[name] = value.decode("latin-1")

        problem = self._check(scope, headers)
        if problem:
            return await _error(*problem)(scope, receive, send)

        body = b""
        if scope["method"] == "POST":
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                body += message.get("body", b"")
                if len(body) > MAX_BODY:
                    return await _error(413, "Request is too large.")(scope, receive, send)
                if not message.get("more_body"):
                    break
        scope.setdefault("state", {})["body"] = body

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                existing = [(k, v) for k, v in message.get("headers", [])
                            if k.decode("latin-1").lower() not in {h.lower() for h in SECURITY_HEADERS}]
                message["headers"] = existing + [(k.lower().encode(), v.encode())
                                                 for k, v in SECURITY_HEADERS.items()]
            await send(message)

        await self.app(scope, receive, send_with_headers)

    def _check(self, scope, headers: dict[str, str]) -> tuple[int, str] | None:
        if headers.get("host") != self.host:
            return 403, "Forbidden."
        method, path = scope["method"], scope["path"]
        if method not in {"GET", "POST"}:
            return 405, "Method not allowed."
        if scope.get("query_string"):
            return 400, "Invalid request."
        origin = headers.get("origin")
        site = headers.get("sec-fetch-site")
        if origin is not None and origin != self.origin:
            return 403, "Forbidden."

        if not path.startswith("/api/"):
            if method != "GET" or site not in (None, "none", "same-origin"):
                return 403, "Forbidden."
            return None

        if site not in (None, "same-origin") or (method == "POST" and origin != self.origin):
            return 403, "Forbidden."
        try:
            morsel = SimpleCookie(headers.get("cookie", "")).get(COOKIE)
        except CookieError:
            morsel = None
        supplied_cookie = morsel.value if morsel else ""
        supplied_secret = headers.get(SECRET_HEADER, "")
        if not (hmac.compare_digest(supplied_secret.encode(), self.secret.encode())
                and hmac.compare_digest(supplied_cookie.encode(), self.cookie.encode())):
            return 403, "Forbidden."

        now = time.monotonic()
        while self.recent and now - self.recent[0] > 60:
            self.recent.popleft()
        if len(self.recent) >= RATE_LIMIT:
            return 429, "Too many requests. Please wait a moment."
        self.recent.append(now)

        if method == "POST":
            if headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                return 415, "Requests must be JSON."
            length = headers.get("content-length")
            if length is not None and (not length.isdigit() or int(length) > MAX_BODY):
                return 413, "Request is too large."
        return None


def _json_body(request: Request, fields: set[str]) -> dict | None:
    try:
        data = json.loads(request.scope["state"]["body"])
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict) or set(data) != fields:
        return None
    return data


def create_app(port: int, inspector: Callable = inspect_url,
               on_quit: Callable[[], None] = lambda: None) -> tuple[Guard, Job]:
    secret, cookie = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    page = (HERE / "page.html").read_text("utf-8").replace("{{SECRET}}", secret)
    job = Job(inspector)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/")
    def index():
        response = HTMLResponse(page)
        response.set_cookie(COOKIE, cookie, httponly=True, samesite="strict", path="/")
        return response

    @app.get("/static/{name}")
    def static(name: str):
        if name not in STATIC:
            return _error(404, "Not found.")
        return FileResponse(HERE / "static" / name, media_type=STATIC[name])

    @app.post("/api/inspect")
    def inspect(request: Request):
        data = _json_body(request, {"url"})
        if data is None or not isinstance(data["url"], str):
            return _error(400, "Invalid request.")
        try:
            parse_target(data["url"])
        except RetrievalError as exc:
            return _error(400, clean(exc))
        if not job.start(data["url"]):
            return _error(409, "An inspection is already running.")
        return job.status()

    @app.get("/api/status")
    def status():
        return job.status()

    @app.get("/api/reference")
    def reference():
        return {"datasets": reference_status()}

    @app.post("/api/cancel")
    def cancel(request: Request):
        if _json_body(request, set()) is None:
            return _error(400, "Invalid request.")
        job.cancel()
        return job.status()

    @app.post("/api/quit")
    def quit_(request: Request):
        if _json_body(request, set()) is None:
            return _error(400, "Invalid request.")
        job.cancel()
        on_quit()
        return {"state": "stopped"}

    return Guard(app, port, secret, cookie), job


def serve(open_browser: bool = True) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((HOST, 0))
    port = sock.getsockname()[1]
    server: uvicorn.Server | None = None

    def stop() -> None:
        if server:
            server.should_exit = True

    app, job = create_app(port, on_quit=stop)
    config = uvicorn.Config(app, host=HOST, port=port, access_log=False, log_level="warning",
                            server_header=False, proxy_headers=False, limit_concurrency=20,
                            timeout_keep_alive=5, lifespan="off")
    server = uvicorn.Server(config)
    url = f"http://{HOST}:{port}/"
    print(f"RepoGuard is running at {url}\nPress Ctrl-C or use Quit in the page to stop.", flush=True)
    if open_browser:
        threading.Timer(0.5, webbrowser.open, (url,)).start()
    try:
        server.run(sockets=[sock])
    except KeyboardInterrupt:
        pass
    finally:
        job.shutdown()
        sock.close()
