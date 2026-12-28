"""Converts an OSV ecosystem archive into RepoGuard datasets without extracting it."""

from __future__ import annotations

import json
import math
import re
import stat
import struct
import sys
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from repoguard.engine.vulnerabilities.dependencies import normalize
from repoguard.engine.vulnerabilities.versions import interpret
from repoguard.reference.sources import CAPABILITIES, PACKAGE_ALIASES, ReferenceDataError, Registry, Source

try:
    import resource
except ImportError:  # Windows
    resource = None

MB = 1024 * 1024


@dataclass(frozen=True)
class ConvertLimits:
    max_entries: int = 500_000
    max_record_bytes: int = 5 * MB
    max_total_bytes: int = 3 * 1024 * MB
    max_records: int = 1_000_000
    max_output_bytes: int = 200 * MB
    max_directory_bytes: int = 128 * MB
    max_memory_bytes: int = 1536 * MB
    max_exclusions: int = 20_000


def _peak_memory() -> int:
    if resource is None:
        return 0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


class _Provenance(Exception):
    pass


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_CWE = re.compile(r"CWE-[0-9]{1,6}")
_SEVERITIES = {"low": "low", "moderate": "moderate", "medium": "moderate", "high": "high", "critical": "critical"}


def safe_json(raw: bytes):
    def pairs(items):
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("duplicate key")
        return out

    def constant(_):
        raise ValueError("invalid number")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def _strings(value, limit: int = 100_000) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, str) for v in value):
        raise ValueError("expected a list of strings")
    return value


def _dict(value) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def _list(value, limit: int = 10_000) -> list:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError("expected a list")
    return value


_CVSS3 = {
    "AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44}, "UI": {"N": .85, "R": .62},
    "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0}, "A": {"H": .56, "L": .22, "N": 0},
}


def cvss3_score(vector: str) -> float | None:
    parts = vector.split("/")
    if parts[0] not in {"CVSS:3.0", "CVSS:3.1"}:
        return None
    try:
        m = dict(p.split(":") for p in parts[1:])
        changed = {"U": False, "C": True}[m["S"]]
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        v = {k: table[m[k]] for k, table in _CVSS3.items()}
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - v["C"]) * (1 - v["I"]) * (1 - v["A"])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = impact + 8.22 * v["AV"] * v["AC"] * pr * v["UI"]
    total = min(1.08 * total if changed else total, 10)
    return math.ceil(round(total * 10, 6)) / 10


def _severity(data: dict, affected: dict) -> tuple[str | None, list[dict]]:
    vectors = []
    for item in _list(affected.get("severity"), 50) or _list(data.get("severity"), 50):
        item = _dict(item)
        if isinstance(item.get("type"), str) and isinstance(item.get("score"), str):
            vectors.append({"type": item["type"], "score": item["score"][:300]})
    label = _dict(data.get("database_specific")).get("severity")
    if isinstance(label, str) and label.lower() in _SEVERITIES:
        return _SEVERITIES[label.lower()], vectors
    scores = [s for v in vectors if (s := cvss3_score(v["score"])) is not None]
    if scores:
        s = max(scores)
        return ("critical" if s >= 9 else "high" if s >= 7 else "moderate" if s >= 4 else "low"), vectors
    return None, vectors


def _ranges(value) -> list[dict]:
    out = []
    for item in _list(value, 1000):
        item = _dict(item)
        if not isinstance(item.get("type"), str):
            raise ValueError("range without type")
        events = []
        for event in _list(item.get("events"), 10_000):
            event = _dict(event)
            if not all(isinstance(v, str) for v in event.values()):
                raise ValueError("bad event")
            events.append(dict(event))
        kept = {"type": item["type"], "events": events}
        if isinstance(item.get("repo"), str):
            kept["repo"] = item["repo"]
        out.append(kept)
    return out


_GHSA = re.compile(r"GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}")


def _rustsec_urls(data: dict, declared: str | None) -> list[str]:
    urls = []
    if declared == "CC-BY-4.0":
        urls += [f"https://github.com/advisories/{a}" for a in _strings(data.get("aliases"), 10_000)
                 if _GHSA.fullmatch(a)]
    for ref in _list(data.get("references"), 1000):
        ref = _dict(ref)
        url, kind = ref.get("url"), ref.get("type")
        if not isinstance(url, str) or not url.startswith("https://") or len(url) > 500 or kind == "PACKAGE":
            continue
        if kind == "ADVISORY" or declared == "CC-BY-4.0":
            urls.append(url)
    return list(dict.fromkeys(urls))[:10]


def convert_record(data: dict, source: Source, ecosystem: str) -> list[dict]:
    """Return one entry per affected package in this ecosystem. Raises ValueError if unusable."""
    db = _dict(data.get("database_specific"))
    license_ = source.license
    declared = db.get("license")
    if declared is not None and declared not in (license_.record_licenses or (license_.spdx,)):
        raise _Provenance("record_license")
    base: dict = {"id": data["id"], "source": source.name}
    for key in ("aliases", "related", "upstream"):
        if values := _strings(data.get(key), 10_000):
            base[key] = values
    for key in ("published", "modified"):
        if isinstance(data.get(key), str):
            base[key] = data[key][:40]
    if isinstance(data.get("summary"), str) and data["summary"]:
        base["summary"] = data["summary"][:500]
    if declared is not None:
        base["license"] = declared
    if source.name == "rust" and (urls := _rustsec_urls(data, declared)):
        base["advisory_urls"] = urls
    cwes = [c for c in _strings(db.get("cwe_ids"), 1000) if _CWE.fullmatch(c)]

    entries, seen_source = [], False
    for affected in _list(data.get("affected")):
        affected = _dict(affected)
        adb = _dict(affected.get("database_specific"))
        origin = adb.get("source")
        if origin is not None:
            if not isinstance(origin, str) or not origin.startswith(source.link):
                raise _Provenance("source_conflict")
            seen_source = True
        ranges = _ranges(affected.get("ranges"))
        package = affected.get("package")
        if package is None:
            if ranges and all(r["type"] == "GIT" for r in ranges):
                continue  # repository-level commit entry with no package
            raise ValueError("affected entry without package")
        package = _dict(package)
        if not isinstance(package.get("ecosystem"), str) or not isinstance(package.get("name"), str) \
                or not package["name"]:
            raise ValueError("bad package")
        if package["ecosystem"] != ecosystem:
            continue
        entry = {**base, "package": package["name"]}
        if origin:
            # Stored relative to the source's registry link to save space.
            entry["source_path"] = origin[len(source.link):][:500]
        if versions := _strings(affected.get("versions")):
            entry["versions"] = versions
        if ranges:
            entry["ranges"] = ranges
        label, vectors = _severity(data, affected)
        if label:
            entry["severity"] = label
        if vectors:
            entry["cvss"] = vectors
        own = [c.get("cweId") for c in _list(adb.get("cwes"), 1000) if isinstance(c, dict)]
        ids = list(dict.fromkeys([*cwes, *(c for c in own if isinstance(c, str) and _CWE.fullmatch(c))]))
        if ids:
            entry["cwe"] = ids
        if isinstance(adb.get("informational"), str):
            entry["informational"] = adb["informational"][:100]
        if interpret(ecosystem, entry).unresolved:
            entry["unresolved"] = True
        entries.append(entry)
    if not seen_source:
        raise _Provenance("source_missing")
    if not entries:
        raise ValueError("no affected package in this ecosystem")
    return entries


@dataclass
class Dataset:
    packages: dict[str, list[dict]] = field(default_factory=dict)
    records: int = 0
    entries: int = 0
    unresolved: int = 0
    excluded: Counter = field(default_factory=Counter)
    sources: Counter = field(default_factory=Counter)
    exclusions: list[dict] = field(default_factory=list)
    unscoped: int = 0


def exclusion_metadata(record_id: str, source: str, ecosystem: str, reason: str, data) -> list[dict] | None:
    """Minimal identifying metadata for an excluded record, or None if its packages are unknown."""
    if not isinstance(data, dict) or not isinstance(data.get("affected"), list):
        return None
    aliases = data.get("aliases")
    aliases = [a for a in aliases[:50] if isinstance(a, str) and _ID.fullmatch(a)] if isinstance(aliases, list) else []
    found: dict[str, dict] = {}
    for affected in data["affected"]:
        if not isinstance(affected, dict):
            return None
        package = affected.get("package")
        ranges = affected.get("ranges") if isinstance(affected.get("ranges"), list) else []
        if package is None:
            if ranges and all(isinstance(r, dict) and r.get("type") == "GIT" for r in ranges):
                continue
            return None
        if not isinstance(package, dict) or not isinstance(package.get("ecosystem"), str):
            return None
        if package["ecosystem"] != ecosystem:
            continue
        name = package.get("name")
        if not isinstance(name, str) or not name or len(name) > 300:
            return None
        key = normalize(ecosystem, name)
        entry = found.setdefault(key, {"id": record_id, "source": source, "ecosystem": ecosystem,
                                       "package": key, "reason": reason})
        if aliases:
            entry["aliases"] = aliases
        for item in ranges:
            repo = item.get("repo") if isinstance(item, dict) and item.get("type") == "GIT" else None
            if isinstance(repo, str):
                alias = PACKAGE_ALIASES.get((ecosystem, key, repo.rstrip("/").removesuffix(".git")))
                if alias:
                    entry["package_alias"] = alias
    return list(found.values()) or None


@dataclass
class Conversion:
    datasets: dict[str, Dataset] = field(default_factory=lambda: {c: Dataset() for c in CAPABILITIES})
    withdrawn: int = 0

    def exclude(self, reason: str, capabilities=CAPABILITIES, metadata: list[dict] | None = None) -> None:
        for capability in capabilities:
            dataset = self.datasets[capability]
            dataset.excluded[reason] += 1
            if metadata:
                dataset.exclusions.extend(metadata)
            else:
                dataset.unscoped += 1


def _check_directory(path: Path, limits: ConvertLimits) -> None:
    """Bound the zip central directory before zipfile loads it into memory."""
    size = path.stat().st_size
    with path.open("rb") as f:
        f.seek(max(0, size - 65_557))
        tail = f.read()
        at = tail.rfind(b"PK\x05\x06")
        if at < 0 or len(tail) - at < 22:
            raise ReferenceDataError("The reference archive is damaged.")
        _, _, _, _, count, directory, _, _ = struct.unpack("<4s4H2LH", tail[at:at + 22])
        if count == 0xFFFF or directory == 0xFFFFFFFF:
            loc = tail[at - 20:at] if at >= 20 else b""
            if len(loc) != 20 or loc[:4] != b"PK\x06\x07":
                raise ReferenceDataError("The reference archive is damaged.")
            offset = struct.unpack("<4sLQL", loc)[2]
            f.seek(offset)
            head = f.read(56)
            if len(head) != 56 or head[:4] != b"PK\x06\x06":
                raise ReferenceDataError("The reference archive is damaged.")
            count, directory = struct.unpack("<QQ", head[32:48])
    if count > limits.max_entries or directory > limits.max_directory_bytes:
        raise ReferenceDataError("The reference archive has too many entries.")


def convert_archive(path: Path, ecosystem: str, registry: Registry, limits: ConvertLimits = ConvertLimits(),
                    check: Callable[[], None] = lambda: None) -> Conversion:
    _check_directory(path, limits)
    result = Conversion()
    total = 0
    output = Counter()
    seen: set[str] = set()
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > limits.max_entries:
                raise ReferenceDataError("The reference archive has too many entries.")
            for index, info in enumerate(infos):
                check()
                if index % 1000 == 0 and _peak_memory() > limits.max_memory_bytes:
                    raise ReferenceDataError("Converting the reference data used too much memory.")
                name = info.orig_filename
                record_id = name[:-5] if name.endswith(".json") else ""
                mode = info.external_attr >> 16
                if not _ID.fullmatch(record_id) or info.is_dir() or stat.S_ISLNK(mode) or info.flag_bits & 1 \
                        or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or record_id in seen:
                    raise ReferenceDataError("The reference archive contains an unexpected entry.")
                seen.add(record_id)
                source, reason, capabilities = registry.classify(record_id, ecosystem)
                affected_caps = (source.capability,) if source else capabilities
                if info.file_size > limits.max_record_bytes:
                    result.exclude("oversized_record", affected_caps)
                    continue
                with archive.open(info) as stream:
                    raw = stream.read(limits.max_record_bytes + 1)
                if len(raw) > limits.max_record_bytes:
                    raise ReferenceDataError("The reference archive contains an oversized record.")
                total += len(raw)
                if total > limits.max_total_bytes:
                    raise ReferenceDataError("The reference archive expands beyond RepoGuard's limits.")
                try:
                    data = safe_json(raw)
                    if not isinstance(data, dict) or data.get("id") != record_id:
                        raise ValueError("mismatched record")
                except (ValueError, RecursionError):
                    result.exclude("malformed_record", affected_caps)
                    continue
                if data.get("withdrawn"):
                    result.withdrawn += 1
                    continue
                if source is None:
                    result.exclude(reason, capabilities, exclusion_metadata(
                        record_id, registry.source_name(record_id), ecosystem, reason, data))
                    continue
                try:
                    entries = convert_record(data, source, ecosystem)
                except _Provenance as exc:
                    result.exclude(str(exc), affected_caps, exclusion_metadata(
                        record_id, source.name, ecosystem, str(exc), data))
                    continue
                except (ValueError, TypeError, AttributeError, RecursionError):
                    result.exclude("malformed_record", affected_caps, exclusion_metadata(
                        record_id, source.name, ecosystem, "malformed_record", data))
                    continue
                dataset = result.datasets[source.capability]
                dataset.records += 1
                dataset.entries += len(entries)
                dataset.sources[source.name] += 1
                if dataset.entries > limits.max_records:
                    raise ReferenceDataError("The reference archive has too many records.")
                output[source.capability] += len(json.dumps(entries, separators=(",", ":")))
                if output[source.capability] > limits.max_output_bytes:
                    raise ReferenceDataError("The converted reference data is too large.")
                for entry in entries:
                    dataset.unresolved += bool(entry.get("unresolved"))
                    key = normalize(ecosystem, entry["package"])
                    if entry["package"] == key:
                        del entry["package"]  # the index key is the package name
                    dataset.packages.setdefault(key, []).append(entry)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, ValueError, OSError):
        raise ReferenceDataError("The reference archive is damaged or unreadable.") from None
    if not seen:
        raise ReferenceDataError("The reference archive is empty.")
    if any(len(d.exclusions) > limits.max_exclusions for d in result.datasets.values()):
        raise ReferenceDataError("Too many reference records had to be excluded.")
    return result
