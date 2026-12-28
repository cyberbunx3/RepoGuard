"""Local reference-data storage, integrity checks and freshness."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from repoguard.reference.sources import (
    CAPABILITIES, ECOSYSTEMS, LICENSES, MALICIOUS, MAX_REGISTRY_BYTES, PACKAGE_ALIASES, VULNERABILITIES,
    ReferenceDataError, git_blob_sha, parse_registry,
)

MANIFEST_FORMAT = "repoguard-manifest-2"
DATASET_FORMAT = "repoguard-dataset-3"
MANIFEST = "manifest.json"
MAX_DATASET_BYTES = 200 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
CLOCK_SKEW = timedelta(minutes=10)
FRESHNESS_DAYS = {VULNERABILITIES: 30, MALICIOUS: 7}
CAPABILITY_NAMES = {VULNERABILITIES: "Vulnerability", MALICIOUS: "Malicious-package"}
_HASH = re.compile(r"[0-9a-f]{64}")
_REVISION = re.compile(r"[0-9a-f]{40}")
_DATA_FILE = re.compile(r"(?:vulnerabilities|malicious)-(?:PyPI|npm|crates\.io)-[0-9a-f]{64}\.json|source-[0-9a-f]{64}\.yaml")


def default_dir() -> Path:
    override = os.environ.get("REPOGUARD_REFERENCE_DIR")
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "RepoGuard" / "reference"


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


def parse_stamp(text) -> datetime:
    if not isinstance(text, str):
        raise ValueError("bad timestamp")
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError("timestamp without timezone")
    return moment


def encode(data) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode()


def read_file(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("not a regular file")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("file too large")
    return raw


def write_atomic(path: Path, raw: bytes) -> None:
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def write_dataset(root: Path, capability: str, ecosystem: str, provenance: dict, packages: dict,
                  exclusions: list[dict] | None = None) -> str:
    """Stream a dataset to disk and name it by its SHA-256."""
    head = encode({"format": DATASET_FORMAT, "capability": capability, "ecosystem": ecosystem,
                   "provenance": provenance, "exclusions": exclusions or []})
    sha, size = hashlib.sha256(), 0
    fd, temp = tempfile.mkstemp(dir=root, prefix=".tmp-")
    try:
        with os.fdopen(fd, "wb") as f:
            def put(chunk: bytes) -> None:
                nonlocal size
                size += len(chunk)
                if size > MAX_DATASET_BYTES:
                    raise ReferenceDataError("The converted reference data is too large.")
                sha.update(chunk)
                f.write(chunk)

            put(head[:-1] + b',"packages":{\n')
            for i, (name, records) in enumerate(packages.items()):
                put((b",\n" if i else b"") + encode(name) + b":" + encode(records))
            put(b"\n}}")
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, root / dataset_name(capability, ecosystem, sha.hexdigest()))
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
    return sha.hexdigest()


def dataset_name(capability: str, ecosystem: str, digest: str) -> str:
    return f"{capability}-{ecosystem}-{digest}.json"


def registry_name(digest: str) -> str:
    return f"source-{digest}.yaml"


def _count(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError("bad count")
    return value


def validate_provenance(p: dict) -> None:
    if not isinstance(p, dict) or not isinstance(p.get("source_url"), str):
        raise ValueError("bad provenance")
    parse_stamp(p.get("downloaded"))
    parse_stamp(p.get("source_timestamp"))
    for key in ("records", "entries", "unresolved", "withdrawn", "unscoped"):
        _count(p.get(key))
    excluded = p.get("excluded")
    if not isinstance(excluded, dict):
        raise ValueError("bad exclusions")
    for n in excluded.values():
        _count(n)
    if p["unscoped"] > sum(excluded.values()):
        raise ValueError("bad exclusions")
    registry = p.get("registry")
    if not isinstance(registry, dict) or not _HASH.fullmatch(str(registry.get("sha256"))) \
            or not _REVISION.fullmatch(str(registry.get("revision"))) \
            or not _REVISION.fullmatch(str(registry.get("blob"))):
        raise ValueError("bad registry reference")
    parse_stamp(registry.get("fetched"))
    sources = p.get("sources")
    if not isinstance(sources, dict):
        raise ValueError("bad sources")
    for name, info in sources.items():
        if not isinstance(info, dict) or not all(isinstance(info.get(k), str) for k in
                                                 ("license", "license_url", "notice", "verified")):
            raise ValueError("bad source")
        _count(info.get("records"))


def read_manifest(root: Path) -> dict:
    data = json.loads(read_file(root / MANIFEST, MAX_MANIFEST_BYTES))
    if not isinstance(data, dict) or data.get("format") != MANIFEST_FORMAT \
            or not isinstance(data.get("datasets"), dict):
        raise ValueError("unknown manifest format")
    for capability, entries in data["datasets"].items():
        if capability not in CAPABILITIES or not isinstance(entries, dict):
            raise ValueError("bad manifest")
        for ecosystem, entry in entries.items():
            if ecosystem not in ECOSYSTEMS or not isinstance(entry, dict):
                raise ValueError("bad manifest entry")
    return data


def _entry(capability: str, ecosystem: str, entry: dict) -> dict:
    digest = entry.get("sha256")
    if not isinstance(digest, str) or not _HASH.fullmatch(digest) \
            or entry.get("file") != dataset_name(capability, ecosystem, digest):
        raise ValueError("bad dataset reference")
    validate_provenance(entry.get("provenance"))
    return entry["provenance"]


def verify_registry(root: Path, capability: str, ecosystem: str, provenance: dict) -> None:
    ref = provenance["registry"]
    raw = read_file(root / registry_name(ref["sha256"]), MAX_REGISTRY_BYTES)
    if hashlib.sha256(raw).hexdigest() != ref["sha256"] or git_blob_sha(raw) != ref["blob"]:
        raise ValueError("registry snapshot mismatch")
    registry = {s.name: s for s in parse_registry(raw).sources}
    for name, info in provenance["sources"].items():
        source = registry.get(name)
        license_ = LICENSES.get(name)
        if source is None or license_ is None or source.license != license_ or source.capability != capability \
                or (ecosystem not in source.ecosystems and "*" not in source.ecosystems) \
                or info["license"] != license_.spdx:
            raise ValueError("source is not approved")


def _valid_record(record, sources: dict) -> bool:
    if not isinstance(record, dict) or not isinstance(record.get("id"), str) \
            or not isinstance(record.get("package", ""), str) or record.get("source") not in sources:
        return False
    for key in ("versions", "aliases", "related", "cwe", "advisory_urls"):
        values = record.get(key, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return False
    ranges, cvss = record.get("ranges", []), record.get("cvss", [])
    return isinstance(ranges, list) and all(isinstance(r, dict) for r in ranges) \
        and isinstance(cvss, list) and all(isinstance(c, dict) for c in cvss)


_PACKAGES = b',"packages":{\n'
_END = b"\n}}"


def _escaped(raw: bytes, at: int) -> bool:
    back = at
    while raw[back - 1:back] == b"\\":
        back -= 1
    return (at - back) % 2 == 1


class Packages:
    """Package index over a verified dataset. Records are decoded only when looked up."""

    def __init__(self, raw: bytes, start: int, sources: dict):
        self._raw, self._sources = raw, sources
        self.exclusions: dict[str, list[dict]] = {}
        self._index: dict[str, tuple[int, int]] = {}
        end = len(raw) - len(_END)
        pos = start
        while pos < end:
            stop = raw.find(b"\n", pos, end + 1)
            if stop < 0:
                raise ValueError("bad package line")
            line_end = stop - 1 if stop < end else stop
            if stop < end and raw[line_end:stop] != b",":
                raise ValueError("bad package line")
            cut = raw.find(b'":[', pos, line_end)
            while cut >= 0 and _escaped(raw, cut):
                cut = raw.find(b'":[', cut + 1, line_end)
            if cut < 0:
                raise ValueError("bad package line")
            name = json.loads(raw[pos:cut + 1])
            if not isinstance(name, str) or name in self._index:
                raise ValueError("bad package name")
            self._index[name] = (cut + 2, line_end)
            pos = stop + 1

    def crate_names(self, name: str) -> list[str]:
        """Indexed crates.io names that differ from `name` only by case or by - and _."""
        if not hasattr(self, "_crates"):
            self._crates: dict[str, list[str]] = {}
            for known in dict.fromkeys([*self._index, *self.exclusions]):
                self._crates.setdefault(known.lower().replace("_", "-"), []).append(known)
        return self._crates.get(name.lower().replace("_", "-"), [])

    def __contains__(self, name: str) -> bool:
        return name in self._index

    def __iter__(self):
        return iter(self._index)

    def get(self, name: str, default=None):
        span = self._index.get(name)
        if span is None:
            return default
        records = json.loads(self._raw[span[0]:span[1]])
        if not isinstance(records, list) or not all(_valid_record(r, self._sources) for r in records):
            raise ValueError("bad record")
        return records


def read_dataset(root: Path, capability: str, ecosystem: str, entry: dict, full: bool = False) -> Packages:
    provenance = _entry(capability, ecosystem, entry)
    raw = read_file(root / entry["file"], MAX_DATASET_BYTES)
    if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError("checksum mismatch")
    newline = raw.find(b"\n")
    if newline < 0 or not raw.endswith(_END) or not raw[:newline + 1].endswith(_PACKAGES):
        raise ValueError("bad dataset layout")
    data = json.loads(raw[:newline + 1 - len(_PACKAGES)] + b"}")
    if not isinstance(data, dict) or data.get("format") != DATASET_FORMAT or data.get("capability") != capability \
            or data.get("ecosystem") != ecosystem or data.get("provenance") != provenance:
        raise ValueError("dataset does not match its manifest")
    verify_registry(root, capability, ecosystem, provenance)
    packages = Packages(raw, newline + 1, provenance["sources"])
    exclusions = data.get("exclusions")
    if not isinstance(exclusions, list):
        raise ValueError("bad exclusions")
    for item in exclusions:
        if not isinstance(item, dict) or item.get("ecosystem") != ecosystem or not all(
                isinstance(item.get(k), str) and item[k] for k in ("id", "source", "package", "reason")):
            raise ValueError("bad exclusion")
        aliases = item.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise ValueError("bad exclusion")
        names = {item["package"]}
        if "package_alias" in item:
            if item["package_alias"] not in {v for (e, n, _), v in PACKAGE_ALIASES.items()
                                             if e == ecosystem and n == item["package"]}:
                raise ValueError("unverified package alias")
            names.add(item["package_alias"])
        for name in names:
            packages.exclusions.setdefault(name, []).append(item)
    if len({i["id"] for i in exclusions}) + provenance["unscoped"] != sum(provenance["excluded"].values()):
        raise ValueError("exclusion count mismatch")
    if full and sum(len(packages.get(name)) for name in packages) != provenance["entries"]:
        raise ValueError("record count mismatch")
    return packages


def freshness(capability: str, provenance: dict, at: datetime | None = None) -> tuple[float, bool]:
    """Age in days from the older timestamp, and whether the data is still fresh."""
    at = at or now()
    downloaded, source = parse_stamp(provenance["downloaded"]), parse_stamp(provenance["source_timestamp"])
    if max(downloaded, source) > at + CLOCK_SKEW:
        raise ValueError("timestamp in the future")
    age = max(0.0, (at - min(downloaded, source)).total_seconds() / 86400)
    return age, age <= FRESHNESS_DAYS[capability]


@dataclass
class DatasetView:
    capability: str
    ecosystem: str
    state: str  # fresh, outdated, missing, damaged
    packages: Packages | dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)
    age_days: float = 0.0

    @property
    def available(self) -> bool:
        return self.state in {"fresh", "outdated"}

    @property
    def excluded(self) -> int:
        return sum(self.provenance.get("excluded", {}).values())

    @property
    def unscoped(self) -> int:
        return self.provenance.get("unscoped", 0)

    def excluded_for(self, name: str) -> list[dict]:
        return getattr(self.packages, "exclusions", {}).get(name, [])

    @property
    def label(self) -> str:
        return f"{CAPABILITY_NAMES[self.capability]} reference data for {self.ecosystem}"


LOAD_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, ReferenceDataError)


class ReferenceStore:
    """Lazily loads and verifies each capability and ecosystem independently."""

    def __init__(self, root: Path, at: datetime | None = None):
        self.root = root
        self.at = at
        self.manifest = read_manifest(root)
        self._cache: dict[tuple[str, str], DatasetView] = {}

    def get(self, capability: str, ecosystem: str) -> DatasetView:
        key = (capability, ecosystem)
        if key not in self._cache:
            entry = self.manifest["datasets"].get(capability, {}).get(ecosystem)
            if entry is None:
                view = DatasetView(capability, ecosystem, "missing")
            else:
                try:
                    packages = read_dataset(self.root, capability, ecosystem, entry)
                    age, fresh = freshness(capability, entry["provenance"], self.at)
                    view = DatasetView(capability, ecosystem, "fresh" if fresh else "outdated",
                                       packages, entry["provenance"], age)
                except LOAD_ERRORS:
                    view = DatasetView(capability, ecosystem, "damaged")
            self._cache[key] = view
        return self._cache[key]


def status(root: Path | None = None, at: datetime | None = None) -> list[dict]:
    """Summarize dataset availability after verifying each dataset's checksum and provenance."""
    root = root or default_dir()
    try:
        datasets = read_manifest(root)["datasets"]
        broken = False
    except LOAD_ERRORS:
        datasets, broken = {}, (root / MANIFEST).exists()
    rows = []
    for capability in CAPABILITIES:
        for ecosystem in ECOSYSTEMS:
            row = {"capability": CAPABILITY_NAMES[capability], "ecosystem": ecosystem,
                   "state": "damaged" if broken else "missing", "updated": None, "age_days": None,
                   "limit_days": FRESHNESS_DAYS[capability], "records": None, "excluded": 0, "unscoped": 0}
            entry = datasets.get(capability, {}).get(ecosystem)
            if entry is not None:
                try:
                    read_dataset(root, capability, ecosystem, entry)
                    provenance = entry["provenance"]
                    age, fresh = freshness(capability, provenance, at)
                    row.update(state="fresh" if fresh else "outdated", updated=provenance["downloaded"],
                               age_days=round(age, 1), records=provenance["records"],
                               excluded=sum(provenance["excluded"].values()), unscoped=provenance["unscoped"])
                except LOAD_ERRORS:
                    row["state"] = "damaged"
            rows.append(row)
    return rows


def prune(root: Path, manifest: dict) -> None:
    keep = set()
    for entries in manifest["datasets"].values():
        for entry in entries.values():
            keep.add(entry.get("file"))
            try:
                keep.add(registry_name(entry["provenance"]["registry"]["sha256"]))
            except (KeyError, TypeError):
                pass
    for path in root.iterdir():
        if _DATA_FILE.fullmatch(path.name) and path.name not in keep:
            path.unlink(missing_ok=True)
