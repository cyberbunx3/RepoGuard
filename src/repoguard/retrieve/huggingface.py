"""Downloads selected files from a public Hugging Face repository."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from urllib.parse import quote

from repoguard.engine.model import Gap, GapKind, Limits
from repoguard.engine.runner import (
    ARCHIVES, DATA, LOCKFILES, MEDIA, OFFICE, PICKLE_SUFFIXES, UNSUPPORTED_MODELS, file_gap,
)
from repoguard.retrieve.http_pin import HttpClient, check_status
from repoguard.retrieve.policy import RetrievalError, Target
from repoguard.retrieve.workspace import create_file, safe_relative

HOST = "https://huggingface.co"
API_KIND = {"model": "models", "dataset": "datasets", "space": "spaces"}
_SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_DOWNLOADS = 300


def _suffix(name: str) -> str:
    name = name.lower()
    return name[name.rfind("."):] if "." in name.lstrip(".") else ""


def _range(client: HttpClient, url: str, start: int, end: int, total: int) -> bytes:
    response, body = client.get_bytes(url, end - start + 1, byte_range=(start, end))
    check_status(response)
    if response.headers.get("content-range") != f"bytes {start}-{end}/{total}" or len(body) != end - start + 1:
        raise RetrievalError("The server sent an unexpected partial download.")
    return body


def _download(client: HttpClient, url: str, project: Path, relative, size: int, digest: str | None) -> None:
    with create_file(project, relative) as sink:
        response = client.fetch(url, sink, size)
    check_status(response)
    if response.size != size:
        raise RetrievalError("A downloaded file did not match its listed size.")
    if digest:
        with open(project / relative, "rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != digest:
                raise RetrievalError("A downloaded file failed its integrity check.")


def retrieve(target: Target, client: HttpClient, project: Path, engine_limits: Limits
             ) -> tuple[list[Gap], list[str], dict[str, int]]:
    revision = f"/revision/{quote(target.ref, safe='')}" if target.ref else ""
    meta = client.get_json(f"{HOST}/api/{API_KIND[target.kind]}/{target.repo}{revision}?blobs=true")
    if meta.get("private") is not False or meta.get("gated") not in (False, None):
        raise RetrievalError("Only public, ungated Hugging Face repositories are supported.")
    sha, siblings = meta.get("sha"), meta.get("siblings")
    if not isinstance(sha, str) or not _SHA.match(sha) or not isinstance(siblings, list):
        raise RetrievalError("Could not read the Hugging Face repository listing.")
    if len(siblings) > client.budget.limits.max_files:
        raise RetrievalError(f"The project has more than {client.budget.limits.max_files} files.")

    prefix = "" if target.kind == "model" else f"{API_KIND[target.kind]}/"
    base = f"{HOST}/{prefix}{target.repo}/resolve/{sha}/"
    gaps: list[Gap] = []
    remote_sizes: dict[str, int] = {}
    downloads = 0
    media = 0

    entries = []
    for item in siblings:
        if not isinstance(item, dict) or not isinstance(item.get("rfilename"), str):
            raise RetrievalError("Could not read the Hugging Face repository listing.")
        size = item.get("size")
        lfs = item.get("lfs") if isinstance(item.get("lfs"), dict) else {}
        digest = lfs.get("sha256") if isinstance(lfs.get("sha256"), str) else None
        entries.append((safe_relative(item["rfilename"]), size if isinstance(size, int) else None, digest))
    # Inspect smaller files first so the download budget covers the most content.
    entries.sort(key=lambda e: (e[1] if e[1] is not None else 0, e[0].as_posix()))

    for relative, size, digest in entries:
        client.budget.check()
        name = relative.as_posix()
        suffix = _suffix(relative.name)
        url = base + quote(name, safe="/")

        def skip(reason: str, kind: GapKind = GapKind.UNSUPPORTED) -> None:
            gaps.append(file_gap(name, reason, kind))

        if size is None or size < 0:
            skip("The size of this file was not listed.", GapKind.FAILED)
            continue
        if suffix in MEDIA:
            media += 1
            continue
        if suffix in UNSUPPORTED_MODELS or suffix in DATA:
            skip("This model or data format cannot be inspected safely yet.")
            continue
        if suffix in ARCHIVES:
            skip("Archives inside a project are not opened.")
            continue
        if suffix in OFFICE:
            skip("Office document contents are not inspected.")
            continue
        if downloads >= MAX_DOWNLOADS:
            skip("Too many files to download in one inspection.")
            continue

        try:
            if suffix == ".safetensors":
                if size < 8:
                    _download(client, url, project, relative, size, digest)
                    downloads += 1
                    continue
                head = _range(client, url, 0, 7, size)
                length = struct.unpack("<Q", head)[0]
                downloads += 1
                if length > engine_limits.max_safetensors_header:
                    skip("The safetensors header is larger than RepoGuard inspects.")
                    continue
                end = min(8 + length, size) - 1
                body = _range(client, url, 8, end, size) if end >= 8 else b""
                with create_file(project, relative) as sink:
                    sink.write(head + body)
                remote_sizes[name] = size
                continue

            if suffix in PICKLE_SUFFIXES or suffix == ".bin":
                limit = engine_limits.max_pickle_bytes
            elif relative.name.lower() in LOCKFILES:
                limit = engine_limits.max_lockfile_bytes
            else:
                limit = engine_limits.max_text_bytes
            if size > limit:
                skip("This file is too large to inspect.")
                continue
            if client.budget.downloaded + size > client.budget.limits.max_download_bytes:
                skip("The download limit was reached before this file.")
                continue
            _download(client, url, project, relative, size, digest)
            downloads += 1
        except FileExistsError:
            skip("This file name conflicts with another file.")

    notes = [f"Inspected Hugging Face {target.kind} {target.repo} at revision {sha[:12]}."]
    if remote_sizes:
        notes.append("Only the headers of safetensors model files were downloaded and checked.")
    if media:
        notes.append(f"{media} image, audio, font or PDF files were skipped based on their file extension. "
                     "Their contents were not downloaded or inspected.")
    return gaps, notes, remote_sizes
