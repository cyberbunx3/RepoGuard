"""URL, host and IP address rules for retrieval."""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit


class RetrievalError(Exception):
    """A retrieval failure with a message safe to show the user."""


class Cancelled(RetrievalError):
    pass


@dataclass(frozen=True)
class RetrievalLimits:
    max_download_bytes: int = 80 * 1024 * 1024
    max_extracted_bytes: int = 300 * 1024 * 1024
    max_file_bytes: int = 15 * 1024 * 1024
    max_files: int = 4000
    max_expansion_ratio: int = 40
    max_metadata_bytes: int = 10 * 1024 * 1024
    max_redirects: int = 3
    request_timeout: float = 20.0
    total_timeout: float = 120.0


@dataclass
class Budget:
    """Shared time, size and cancellation limits for one retrieval."""

    limits: RetrievalLimits = field(default_factory=RetrievalLimits)
    cancel: threading.Event = field(default_factory=threading.Event)
    downloaded: int = 0
    deadline: float = 0.0

    def __post_init__(self) -> None:
        self.deadline = time.monotonic() + self.limits.total_timeout

    def check(self) -> None:
        if self.cancel.is_set():
            raise Cancelled("The inspection was cancelled.")
        if time.monotonic() > self.deadline:
            raise RetrievalError("Downloading the project took too long.")

    def spend(self, count: int) -> None:
        self.downloaded += count
        if self.downloaded > self.limits.max_download_bytes:
            raise RetrievalError("The project is larger than RepoGuard's download limit.")
        self.check()


OSV_HOST = "osv-vulnerabilities.storage.googleapis.com"
GITHUB_HOSTS = frozenset({"api.github.com", "codeload.github.com"})
HF_HOSTS = frozenset({"huggingface.co", "cdn-lfs.huggingface.co"})
_HF_CDN = re.compile(r"^(?:cdn-lfs(?:-[a-z0-9-]+)?|(?:cas-bridge|transfer)\.xethub|[a-z0-9-]+\.[a-z0-9-]+\.cdn)\.hf\.co$")


def host_allowed(source: str, host: str) -> bool:
    if source == "github":
        return host in GITHUB_HOSTS
    if source == "huggingface":
        return host in HF_HOSTS or bool(_HF_CDN.match(host))
    if source == "osv":
        return host == OSV_HOST
    if source == "osv-registry":
        return host == "api.github.com"
    return False


_BLOCKED_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
    "2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)]


def ip_allowed(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return False
    return not any(ip.version == net.version and ip in net for net in _BLOCKED_NETS)


@dataclass(frozen=True)
class Target:
    source: str  # github or huggingface
    kind: str  # repository, model, dataset, space
    repo: str  # owner/name
    ref: str | None = None


_GH_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GH_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_HF_NAME = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,95})$")
_REF = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_HF_RESERVED = {"models", "datasets", "spaces", "docs", "blog", "papers", "collections", "organizations",
                "settings", "login", "join", "pricing", "tasks", "learn", "chat", "api", "posts", "new"}


def parse_target(url: str) -> Target:
    """Turn a pasted project link into a validated target."""
    if not isinstance(url, str) or len(url) > 2048:
        raise RetrievalError("Please paste a valid project link.")
    url = url.strip()
    if any(ord(c) < 33 or ord(c) > 126 for c in url) or "\\" in url:
        raise RetrievalError("The link contains unsupported characters.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RetrievalError("Please paste a valid project link.") from None
    if parts.scheme != "https":
        raise RetrievalError("The link must start with https://.")
    if parts.username is not None or parts.password is not None or port is not None or "@" in parts.netloc:
        raise RetrievalError("Links with login details or custom ports are not supported.")
    host = (parts.hostname or "").lower()
    segments = [s for s in parts.path.split("/") if s]

    if host in {"github.com", "www.github.com"}:
        if len(segments) < 2:
            raise RetrievalError("Use a GitHub repository link such as https://github.com/owner/project.")
        owner, name = segments[0], segments[1].removesuffix(".git")
        if not _GH_OWNER.match(owner) or not _GH_REPO.match(name) or name in {".", ".."}:
            raise RetrievalError("That GitHub repository name is not valid.")
        ref = None
        if len(segments) > 2:
            if len(segments) == 4 and segments[2] in {"tree", "commit"} and _REF.match(segments[3]) \
                    and segments[3] not in {".", ".."}:
                ref = segments[3]
            else:
                raise RetrievalError("Use the main GitHub repository link, or a link to a branch or commit.")
        return Target("github", "repository", f"{owner}/{name}", ref)

    if host in {"huggingface.co", "www.huggingface.co"}:
        kind = "model"
        if segments and segments[0] in {"datasets", "spaces"}:
            kind = segments[0][:-1]
            segments = segments[1:]
        elif segments and segments[0].lower() in _HF_RESERVED:
            raise RetrievalError("Use a link to a Hugging Face model, dataset or Space.")
        if len(segments) < 2:
            raise RetrievalError("Use a Hugging Face link such as https://huggingface.co/owner/model.")
        owner, name = segments[0], segments[1]
        if not (_HF_NAME.match(owner) and _HF_NAME.match(name)):
            raise RetrievalError("That Hugging Face repository name is not valid.")
        ref = None
        if len(segments) > 2:
            if len(segments) == 4 and segments[2] == "tree" and _REF.match(segments[3]) \
                    and segments[3] not in {".", ".."}:
                ref = segments[3]
            else:
                raise RetrievalError("Use the main Hugging Face repository link.")
        return Target("huggingface", kind, f"{owner}/{name}", ref)

    raise RetrievalError("RepoGuard supports public GitHub and Hugging Face links only.")
