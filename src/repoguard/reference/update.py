"""Manual update of the local reference data."""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from datetime import timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable, Iterable

from repoguard.reference import store
from repoguard.reference.convert import ConvertLimits, convert_archive
from repoguard.reference.sources import (
    CAPABILITIES, ECOSYSTEMS, LICENSES, MAX_REGISTRY_BYTES, ReferenceDataError, Registry, git_blob_sha,
    parse_registry,
)
from repoguard.retrieve.http_pin import HttpClient, check_status
from repoguard.retrieve.policy import OSV_HOST, Budget, Cancelled, RetrievalError, RetrievalLimits
from repoguard.retrieve.workspace import _try_lock

MAX_ARCHIVE_BYTES = 400 * 1024 * 1024
UPDATE_LIMITS = RetrievalLimits(max_download_bytes=MAX_ARCHIVE_BYTES + 2 * MAX_REGISTRY_BYTES,
                                max_metadata_bytes=2 * MAX_REGISTRY_BYTES, max_redirects=0,
                                request_timeout=30.0, total_timeout=900.0)
REGISTRY_REPO = "https://api.github.com/repos/google/osv.dev"
REGISTRY_MAX_AGE = timedelta(days=30)
ClientFactory = Callable[[str, Budget], HttpClient]


@dataclass
class UpdateResult:
    ecosystem: str
    ok: bool
    message: str
    downloaded: int = 0


def archive_url(ecosystem: str) -> str:
    return f"https://{OSV_HOST}/{ecosystem}/all.zip"


class _RateLimited(Exception):
    pass


def _registry_get(client: HttpClient, url: str, limit: int, accept: str) -> bytes:
    response, body = client.get_bytes(url, limit, accept=accept)
    if response.status == 429 or (response.status == 403 and (
            response.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in response.headers)):
        raise _RateLimited
    check_status(response)
    return body


def fetch_registry(client: HttpClient) -> tuple[Registry, dict]:
    body = _registry_get(client, f"{REGISTRY_REPO}/commits/master", 100, "application/vnd.github.sha")
    revision = body.decode("ascii", "replace").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ReferenceDataError("The OSV source registry revision could not be verified.")
    body = _registry_get(client, f"{REGISTRY_REPO}/contents/source.yaml?ref={revision}",
                         2 * MAX_REGISTRY_BYTES, "application/vnd.github+json")
    try:
        info = json.loads(body)
        if not isinstance(info, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise ReferenceDataError("The OSV source registry could not be read.") from None
    try:
        if info.get("type") != "file" or info.get("encoding") != "base64" or info.get("path") != "source.yaml":
            raise ValueError
        raw = base64.b64decode("".join(str(info.get("content", "")).split()), validate=True)
    except (ValueError, binascii.Error):
        raise ReferenceDataError("The OSV source registry could not be read.") from None
    blob = git_blob_sha(raw)
    if blob != info.get("sha") or len(raw) != info.get("size"):
        raise ReferenceDataError("The OSV source registry failed its integrity check.")
    registry = parse_registry(raw)
    return registry, {"repository": "google/osv.dev", "path": "source.yaml", "revision": revision,
                      "blob": blob, "sha256": registry.sha256, "fetched": store.stamp(store.now())}


def fallback_registry(root: Path, manifest: dict) -> tuple[Registry, dict]:
    """Reuse the most recently fetched verified snapshot if it is at most 30 days old."""
    candidates = []
    for capability, entries in manifest["datasets"].items():
        for ecosystem, entry in entries.items():
            try:
                store.read_dataset(root, capability, ecosystem, entry)
                ref = entry["provenance"]["registry"]
                candidates.append((store.parse_stamp(ref["fetched"]), ref))
            except store.LOAD_ERRORS:
                continue
    if not candidates:
        raise ReferenceDataError("GitHub's request limit was reached and no verified source registry is saved.")
    fetched, ref = max(candidates, key=lambda c: c[0])
    age = store.now() - fetched
    if age < -store.CLOCK_SKEW or age > REGISTRY_MAX_AGE:
        raise ReferenceDataError("GitHub's request limit was reached and the saved source registry is more "
                                 "than 30 days old. Please try again later.")
    try:
        raw = store.read_file(root / store.registry_name(ref["sha256"]), MAX_REGISTRY_BYTES)
        if hashlib.sha256(raw).hexdigest() != ref["sha256"] or git_blob_sha(raw) != ref["blob"]:
            raise ValueError
        registry = parse_registry(raw)
    except store.LOAD_ERRORS:
        raise ReferenceDataError("The saved source registry could not be verified.") from None
    return registry, {**ref, "fallback": True}


def _download(client: HttpClient, ecosystem: str, target: Path) -> tuple[int, str, str]:
    with target.open("wb") as sink:
        response = client.fetch(archive_url(ecosystem), sink, MAX_ARCHIVE_BYTES, accept="application/zip")
    check_status(response)
    if response.status != 200:
        raise ReferenceDataError("The reference download was incomplete.")
    hashes = dict(p.strip().split("=", 1) for p in response.headers.get("x-goog-hash", "").split(",") if "=" in p)
    md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
    with target.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            md5.update(chunk)
            sha.update(chunk)
    if hashes.get("md5") != base64.b64encode(md5.digest()).decode():
        raise ReferenceDataError("The reference download failed its integrity check.")
    try:
        modified = parsedate_to_datetime(response.headers.get("last-modified", ""))
        if modified.tzinfo is None:
            raise ValueError
    except (TypeError, ValueError):
        raise ReferenceDataError("The reference download has no valid timestamp.") from None
    if modified > store.now() + store.CLOCK_SKEW:
        raise ReferenceDataError("The reference download has a timestamp in the future.")
    return response.size, store.stamp(modified), sha.hexdigest()


def _empty_dataset(root: Path, manifest: dict, capability: str, ecosystem: str, excluded: int) -> str:
    """Describe why an empty dataset was rejected and what remains in its place."""
    name = store.CAPABILITY_NAMES[capability]
    reason = f"The reference archive contained no usable {name.lower()} records"
    if excluded:
        reason += f" ({excluded} excluded)"
    previous = manifest["datasets"].get(capability, {}).get(ecosystem)
    kept = "No data was stored, so scans that need it will be incomplete."
    if previous is not None:
        try:
            store.read_dataset(root, capability, ecosystem, previous)
            store.freshness(capability, previous["provenance"])
            kept = f"Previous {name.lower()} data was kept."
        except store.LOAD_ERRORS:
            kept = f"The previous {name.lower()} data is damaged, so scans that need it will be incomplete."
    return f"{name} update failed. {reason}. {kept}"


def _update_ecosystem(root: Path, manifest: dict, ecosystem: str, registry: Registry, registry_ref: dict,
                      client: HttpClient, limits: ConvertLimits) -> tuple[dict, UpdateResult]:
    with tempfile.TemporaryDirectory(dir=root, prefix=".tmp-") as work:
        archive = Path(work) / "archive.zip"
        size, modified, archive_sha = _download(client, ecosystem, archive)
        downloaded = store.stamp(store.now())
        conversion = convert_archive(archive, ecosystem, registry, limits, client.budget.check)
    if not any(d.records for d in conversion.datasets.values()):
        raise ReferenceDataError("The reference archive contained no usable records.")
    updated = copy.deepcopy(manifest)
    summary = []
    written, failed = [], []
    for capability in CAPABILITIES:
        data = conversion.datasets[capability]
        if not data.records:
            # OSV gives no sign that a dataset is intentionally empty, so never store one as fresh.
            failed.append(_empty_dataset(root, manifest, capability, ecosystem, sum(data.excluded.values())))
            continue
        provenance = {
            "source_url": archive_url(ecosystem), "archive_sha256": archive_sha,
            "downloaded": downloaded, "source_timestamp": modified,
            "records": data.records, "entries": data.entries, "unresolved": data.unresolved,
            "withdrawn": conversion.withdrawn, "excluded": dict(data.excluded), "unscoped": data.unscoped,
            "registry": registry_ref,
            "sources": {name: {"license": LICENSES[name].spdx, "license_url": LICENSES[name].url,
                               "link": LICENSES[name].link,
                               "notice": LICENSES[name].notice, "verified": LICENSES[name].verified,
                               "records": n} for name, n in sorted(data.sources.items())},
        }
        digest = store.write_dataset(root, capability, ecosystem, provenance, data.packages, data.exclusions)
        entry = {"file": store.dataset_name(capability, ecosystem, digest), "sha256": digest,
                 "provenance": provenance}
        data.packages.clear()
        updated["datasets"].setdefault(capability, {})[ecosystem] = entry
        written.append(capability)
        excluded = sum(data.excluded.values())
        text = f"{data.records} {store.CAPABILITY_NAMES[capability].lower()} records"
        if excluded:
            text += f" ({excluded} excluded; scans of the affected packages will be incomplete)" \
                if not data.unscoped else f" ({excluded} excluded, so coverage is incomplete)"
        summary.append(text)
    for capability in written:
        entry = updated["datasets"][capability][ecosystem]
        try:
            store.read_dataset(root, capability, ecosystem, entry, full=True)
            store.freshness(capability, entry["provenance"])
        except store.LOAD_ERRORS:
            raise ReferenceDataError("The new reference data failed validation.") from None
    client.budget.check()
    store.write_atomic(root / store.MANIFEST, store.encode(updated))
    message = " ".join([f"{ecosystem}: updated " + " and ".join(summary) + ".", *failed])
    return updated, UpdateResult(ecosystem, not failed, message, size)


def update_reference(ecosystems: Iterable[str] | None = None, root: Path | None = None,
                     cancel: threading.Event | None = None, *, client_factory: ClientFactory = HttpClient,
                     limits: ConvertLimits = ConvertLimits(),
                     on_progress: Callable[[str], None] | None = None) -> list[UpdateResult]:
    """Update each ecosystem independently. A failed ecosystem keeps its previous data and timestamps.

    An empty dataset is rejected on its own, while the ecosystem's other dataset is still updated.
    """
    chosen = list(dict.fromkeys(ecosystems or ECOSYSTEMS))
    if any(e not in ECOSYSTEMS for e in chosen):
        raise ReferenceDataError("Unsupported ecosystem.")
    root = root or store.default_dir()
    cancel = cancel or threading.Event()
    progress = on_progress or (lambda message: None)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink():
        raise ReferenceDataError("The reference data folder is not safe to use.")
    lock = os.open(root / ".lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if not _try_lock(lock):
            raise ReferenceDataError("Another reference data update is already running.")
        try:
            manifest = store.read_manifest(root)
        except store.LOAD_ERRORS:
            if (root / store.MANIFEST).exists() and set(chosen) != set(ECOSYSTEMS):
                raise ReferenceDataError("The reference data index is damaged. Update all ecosystems to rebuild it.")
            manifest = {"format": store.MANIFEST_FORMAT, "datasets": {c: {} for c in CAPABILITIES}}
        progress("Checking the OSV source registry")
        try:
            registry, registry_ref = fetch_registry(client_factory("osv-registry", Budget(UPDATE_LIMITS, cancel)))
        except _RateLimited:
            registry, registry_ref = fallback_registry(root, manifest)
            progress(f"GitHub's request limit was reached. Using the saved source registry from "
                     f"{registry_ref['fetched'][:10]}.")
        store.write_atomic(root / store.registry_name(registry.sha256), registry.raw)
        results = []
        try:
            for ecosystem in chosen:
                progress(f"Updating {ecosystem} reference data")
                try:
                    client = client_factory("osv", Budget(UPDATE_LIMITS, cancel))
                    manifest, result = _update_ecosystem(root, manifest, ecosystem, registry, registry_ref,
                                                         client, limits)
                except Cancelled:
                    raise
                except (ReferenceDataError, RetrievalError) as exc:
                    result = UpdateResult(ecosystem, False, f"{ecosystem}: update failed. {exc} "
                                                            "Previous data was kept.")
                except (OSError, MemoryError) as exc:
                    result = UpdateResult(ecosystem, False, f"{ecosystem}: update failed ({type(exc).__name__}). "
                                                            "Previous data was kept.")
                results.append(result)
                progress(result.message)
        finally:
            if (root / store.MANIFEST).exists():
                try:
                    store.prune(root, store.read_manifest(root))
                except store.LOAD_ERRORS:
                    pass
        return results
    finally:
        os.close(lock)
