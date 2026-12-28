"""HTTPS client that only connects to allowlisted hosts at pre-checked IP addresses."""

from __future__ import annotations

import http.client
import io
import json
import os
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from typing import BinaryIO, Callable
from urllib.parse import urljoin, urlsplit

from repoguard.retrieve.policy import Budget, RetrievalError, host_allowed, ip_allowed

REDIRECTS = {301, 302, 303, 307, 308}
CHUNK = 64 * 1024


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    size: int


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # python.org builds on macOS may ship without a configured certificate store.
    if sys.platform == "darwin" and not context.cert_store_stats().get("x509_ca") \
            and os.path.exists("/etc/ssl/cert.pem"):
        context.load_verify_locations("/etc/ssl/cert.pem")
    return context


def system_resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in infos))


class _PinnedConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, 443, timeout=timeout, context=context)
        self._address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._address, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


class HttpClient:
    def __init__(self, source: str, budget: Budget,
                 resolve: Callable[[str], list[str]] = system_resolve,
                 connect: Callable[[str, str, float], http.client.HTTPConnection] | None = None):
        self.source = source
        self.budget = budget
        self._resolve = resolve
        self._context = None if connect else _tls_context()
        self._connect = connect or (lambda host, ip, timeout: _PinnedConnection(host, ip, timeout, self._context))

    def _check_url(self, url: str) -> tuple[str, str]:
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise RetrievalError("The server sent an invalid address.") from None
        host = (parts.hostname or "").lower()
        if parts.scheme != "https" or port not in (None, 443) or parts.username or parts.password \
                or not host_allowed(self.source, host):
            raise RetrievalError("RepoGuard blocked a request to an address it does not trust.")
        path = parts.path or "/"
        return host, path + (f"?{parts.query}" if parts.query else "")

    def _lookup(self, host: str) -> list[str]:
        """Resolve in a background thread so a stalled lookup cannot outlive the deadline."""
        result: list = []

        def run() -> None:
            try:
                result.append(self._resolve(host))
            except Exception as exc:
                result.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        limit = min(time.monotonic() + self.budget.limits.request_timeout, self.budget.deadline)
        while thread.is_alive():
            self.budget.check()
            remaining = limit - time.monotonic()
            if remaining <= 0:
                self.budget.check()
                raise RetrievalError(f"Looking up {host} took too long.")
            thread.join(min(remaining, 0.05))
        if isinstance(result[0], Exception):
            raise RetrievalError(f"Could not reach {host}.") from None
        return result[0]

    def _address(self, host: str) -> str:
        addresses = self._lookup(host)
        if not addresses or not all(ip_allowed(a) for a in addresses):
            raise RetrievalError("RepoGuard blocked a connection to a private or internal network address.")
        return next((a for a in addresses if ":" not in a), addresses[0])

    def fetch(self, url: str, sink: BinaryIO, max_bytes: int, *, byte_range: tuple[int, int] | None = None,
              accept: str = "*/*") -> Response:
        headers = {"User-Agent": "RepoGuard/0.1", "Accept": accept, "Accept-Encoding": "identity"}
        if byte_range:
            headers["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
        for _ in range(self.budget.limits.max_redirects + 1):
            self.budget.check()
            host, path = self._check_url(url)
            connection = self._connect(host, self._address(host), self.budget.limits.request_timeout)
            try:
                connection.request("GET", path, headers=headers)
                reply = connection.getresponse()
                reply_headers = {k.lower(): v for k, v in reply.getheaders()}
                hashes = [v for k, v in reply.getheaders() if k.lower() == "x-goog-hash"]
                if hashes:
                    reply_headers["x-goog-hash"] = ",".join(hashes)
                if reply.status in REDIRECTS:
                    location = reply_headers.get("location")
                    if not location:
                        raise RetrievalError("The server sent an invalid redirect.")
                    url = urljoin(url, location)
                    continue
                if reply.status not in (200, 206):
                    return Response(reply.status, reply_headers, 0)
                if reply_headers.get("content-encoding", "identity").lower() != "identity":
                    raise RetrievalError("The server sent an unexpected compressed response.")
                if byte_range and reply.status != 206:
                    raise RetrievalError("The server did not support a partial download.")
                declared = reply_headers.get("content-length", "")
                if declared.isdigit() and int(declared) > max_bytes:
                    raise RetrievalError("A download was larger than RepoGuard's limit.")
                size = 0
                while chunk := reply.read(CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise RetrievalError("A download was larger than RepoGuard's limit.")
                    self.budget.spend(len(chunk))
                    sink.write(chunk)
                if declared.isdigit() and size != int(declared):
                    raise RetrievalError("The download ended early.")
                return Response(reply.status, reply_headers, size)
            except (OSError, http.client.HTTPException):
                raise RetrievalError(f"The connection to {host} failed.") from None
            finally:
                connection.close()
        raise RetrievalError("The server redirected too many times.")

    def get_bytes(self, url: str, max_bytes: int, **kwargs) -> tuple[Response, bytes]:
        buffer = io.BytesIO()
        response = self.fetch(url, buffer, max_bytes, **kwargs)
        return response, buffer.getvalue()

    def get_json(self, url: str, accept: str = "application/json") -> dict:
        response, body = self.get_bytes(url, self.budget.limits.max_metadata_bytes, accept=accept)
        check_status(response)
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            raise RetrievalError("The server sent an unreadable response.") from None
        if not isinstance(data, dict):
            raise RetrievalError("The server sent an unexpected response.")
        return data


def check_status(response: Response) -> None:
    if response.status in (200, 206):
        return
    if response.status in (401, 403, 404):
        if response.headers.get("x-ratelimit-remaining") == "0":
            raise RetrievalError("The service's request limit was reached. Please try again later.")
        raise RetrievalError("The project was not found or is not public.")
    if response.status == 429:
        raise RetrievalError("The service's request limit was reached. Please try again later.")
    raise RetrievalError(f"The server returned an error ({response.status}).")
