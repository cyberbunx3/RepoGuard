"""Runs the four inspectors over a folder of inert files."""

from __future__ import annotations

import os
import stat
import time
from dataclasses import replace
from pathlib import Path

from repoguard.engine import code, malware, secrets, vulnerabilities
from repoguard.engine.assess import DISCLAIMER, assess, coverage
from repoguard.engine.model import (
    CATEGORY_NAMES, Category, CheckResult, Context, Gap, GapKind, InspectionTimeout, Limits,
    ProjectFile, Report, Severity,
)
from repoguard.engine.vulnerabilities.dependencies import is_dependency_file
from repoguard.knowledge import load_rules
from repoguard.reference.store import LOAD_ERRORS, ReferenceStore
from repoguard.report import mask_text, sanitize

# Secrets run first so their values can be masked everywhere.
INSPECTORS = (
    (Category.SECRETS, secrets.inspect),
    (Category.MALWARE, malware.inspect),
    (Category.VULNERABILITIES, vulnerabilities.inspect),
    (Category.CODE, code.inspect),
)

PICKLE_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill"}
UNSUPPORTED_MODELS = {".gguf", ".ggml", ".onnx", ".h5", ".hdf5", ".keras", ".pb", ".tflite",
                      ".mlmodel", ".mlpackage", ".engine", ".npy", ".npz", ".msgpack", ".pdparams",
                      ".caffemodel", ".ot", ".llamafile", ".mar", ".pte", ".pt2", ".torchscript"}
ARCHIVES = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".egg", ".jar",
            ".war", ".apk", ".dmg", ".iso", ".deb", ".rpm", ".msi", ".pkg", ".zst", ".cab", ".nupkg",
            ".vsix", ".crx", ".xpi", ".gem", ".aar", ".ipa"}
MEDIA = {
    ".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF8",), ".webp": (b"RIFF",), ".ico": (b"\x00\x00\x01\x00", b"\x89PNG"),
    ".woff": (b"wOFF",), ".woff2": (b"wOF2",), ".ttf": (b"\x00\x01\x00\x00", b"true"),
    ".otf": (b"OTTO",), ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
    ".wav": (b"RIFF",), ".bmp": (b"BM",), ".pdf": (b"%PDF",),
}
LOCKFILES = {"package-lock.json", "poetry.lock", "cargo.lock", "pipfile.lock"}
OFFICE = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp"}
DATA = {".parquet", ".arrow", ".feather", ".tfrecord", ".lance", ".avro", ".orc", ".db",
        ".sqlite", ".sqlite3", ".duckdb", ".idx"}
TEXT_SUFFIXES = {".txt", ".md", ".rst", ".json", ".jsonl", ".csv", ".tsv", ".toml", ".yaml", ".yml",
                 ".ini", ".cfg", ".xml", ".html", ".css", ".log", ".lock"}
CONFIG_NAMES = {"package.json", "manifest.json", "config.json", "tokenizer_config.json",
                "preprocessor_config.json"}


def affected_categories(path: str) -> tuple[Category, ...] | None:
    """Categories a skipped file could materially affect, or None if unknown."""
    name = path.rsplit("/", 1)[-1].lower()
    suffix = name[name.rfind("."):] if "." in name.lstrip(".") else ""
    probe = ProjectFile(path, b"", 0, False, "text")
    if suffix in PICKLE_SUFFIXES or suffix in UNSUPPORTED_MODELS or suffix in {".safetensors", ".bin"}:
        return (Category.MALWARE,)
    if suffix in OFFICE:
        return (Category.MALWARE, Category.SECRETS)
    if suffix in DATA:
        return (Category.SECRETS,)
    if suffix in malware.EXECUTABLE_SUFFIXES - {""} or suffix in {".pyc", ".class", ".wasm"}:
        return (Category.MALWARE, Category.CODE)
    found: list[Category] = []
    if is_dependency_file(probe):
        found += [Category.VULNERABILITIES, Category.MALWARE, Category.SECRETS]
    if code.language(probe) or suffix == ".ipynb" or name in CONFIG_NAMES or code._is_dockerfile(name) \
            or code._is_workflow(probe):
        found += [Category.CODE, Category.MALWARE, Category.SECRETS]
    elif suffix in TEXT_SUFFIXES or name.startswith(".env"):
        found += [Category.SECRETS, Category.MALWARE]
    if found and (suffix in code.PYTHON | code.JAVASCRIPT | {".json", ".toml", ".ini", ".cfg"}
                  or name.startswith(".env")):
        found.append(Category.VULNERABILITIES)
    return tuple(dict.fromkeys(found)) or None


def file_gap(path: str, reason: str, kind: GapKind = GapKind.UNSUPPORTED) -> Gap:
    return Gap(None, path, reason, kind, affected_categories(path))
MAX_PER_RULE_PER_FILE = 5
UNCAPPED_RULES = {"vulnerabilities.known_dependency", "vulnerabilities.potential_exposure",
                  "vulnerabilities.uncertain_dependency", "malware.malicious_package"}


def _read(path: str, limit: int) -> tuple[bytes, int]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        return handle.read(limit + 1), info.st_size


def _decode(data: bytes) -> str | None:
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        return text if text.count("\ufffd") <= max(1, len(text) // 100) else None


def _classify(rel: str, full: str, limits: Limits) -> ProjectFile:
    name = rel.rsplit("/", 1)[-1].lower()
    suffix = name[name.rfind("."):] if "." in name.lstrip(".") else ""

    def load(limit: int, kind: str) -> ProjectFile:
        data, size = _read(full, limit)
        return ProjectFile(rel, data[:limit], size, len(data) > limit, kind)

    if suffix == ".safetensors":
        return load(limits.max_safetensors_header + 8, "safetensors")
    if suffix in UNSUPPORTED_MODELS:
        return load(4096, "model_unsupported")
    if suffix in PICKLE_SUFFIXES:
        return load(limits.max_pickle_bytes, "pickle")
    if suffix in ARCHIVES:
        return load(4096, "archive")
    if suffix in OFFICE:
        return load(4096, "office")

    head, size = _read(full, 8192)
    if suffix == ".bin" and (head.startswith(b"PK\x03\x04") or head[:1] == b"\x80"):
        return load(limits.max_pickle_bytes, "pickle")
    if suffix in MEDIA and head.startswith(MEDIA[suffix]):
        return load(limits.max_binary_scan_bytes, "media")
    if _decode(head[:8192]) is not None:
        limit = limits.max_lockfile_bytes if name in LOCKFILES else limits.max_text_bytes
        file = load(limit, "text")
        if file.truncated:
            return ProjectFile(rel, file.data, file.size, True, "oversized_text")
        text = _decode(file.data)
        if text is not None:
            return ProjectFile(rel, file.data, file.size, False, "text", text)
    return load(limits.max_binary_scan_bytes, "binary")


def _collect(root: Path, limits: Limits, deadline: float) -> tuple[list[ProjectFile], list[Gap]]:
    files: list[ProjectFile] = []
    gaps: list[Gap] = []
    total = 0
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            with os.scandir(folder) as listing:
                entries = sorted(listing, key=lambda e: e.name)
        except OSError:
            gaps.append(Gap(None, folder.relative_to(root).as_posix(), "This folder could not be opened."))
            continue
        for entry in entries:
            rel = Path(entry.path).relative_to(root).as_posix()
            if time.monotonic() > deadline:
                gaps.append(Gap(None, None, "The inspection ran out of time while reading files.", GapKind.FAILED, tuple(Category)))
                return files, gaps
            if entry.is_symlink():
                gaps.append(Gap(None, rel, "Symbolic links are not followed.", GapKind.UNSUPPORTED))
            elif entry.is_dir(follow_symlinks=False):
                pending.append(Path(entry.path))
            elif not entry.is_file(follow_symlinks=False):
                gaps.append(Gap(None, rel, "Special files are not inspected.", GapKind.UNSUPPORTED))
            else:
                if len(files) >= limits.max_files:
                    gaps.append(Gap(None, None, f"The project has more than {limits.max_files} files.", GapKind.FAILED, tuple(Category)))
                    return files, gaps
                try:
                    file = _classify(rel, entry.path, limits)
                except OSError:
                    gaps.append(file_gap(rel, "This file could not be read.", GapKind.FAILED))
                    continue
                total += len(file.data)
                if total > limits.max_total_bytes:
                    gaps.append(Gap(None, None, "The project is larger than RepoGuard inspects.", GapKind.FAILED, tuple(Category)))
                    return files, gaps
                files.append(file)
                reason = _unsupported_reason(file)
                if reason:
                    gap = file_gap(rel, reason)
                    if file.kind == "binary" and malware.executable_type(file.data):
                        gap = replace(gap, affects=(Category.MALWARE, Category.CODE))
                    gaps.append(gap)
    return files, gaps


def _unsupported_reason(file: ProjectFile) -> str | None:
    return {
        "model_unsupported": "This model or data format cannot be inspected safely yet.",
        "archive": "Archives inside a project are not opened.",
        "office": "Office document contents are not inspected.",
        "oversized_text": "This text file is too large to inspect.",
        "binary": "The contents of this binary file cannot be inspected.",
    }.get(file.kind)


def _limit_repeats(findings):
    counts: dict[tuple[str, str], int] = {}
    seen = set()
    kept = []
    for finding in findings:
        identity = (finding.rule_id, finding.file, finding.line, finding.detail)
        if finding.rule_id in UNCAPPED_RULES:
            identity += (tuple(finding.references),)
        key = (finding.rule_id, finding.file)
        if identity in seen:
            continue
        seen.add(identity)
        counts[key] = counts.get(key, 0) + 1
        if counts[key] <= MAX_PER_RULE_PER_FILE or finding.rule_id in UNCAPPED_RULES:
            kept.append(finding)
    return kept


def run_inspection(path: str | os.PathLike, reference_path: str | os.PathLike | None = None,
                   limits: Limits = Limits(), remote_sizes: dict[str, int] | None = None) -> Report:
    """Inspect a local folder in this process without executing any of its contents."""
    load_rules()
    root = Path(path)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Inspection target must be a real folder.")
    root = root.resolve()
    deadline = time.monotonic() + limits.timeout_seconds
    files, gaps = _collect(root, limits, deadline)
    if remote_sizes:
        # Header-only safetensors downloads keep the full remote file size for layout checks.
        files = [replace(f, size=remote_sizes[f.path]) if f.kind == "safetensors" and f.path in remote_sizes
                 else f for f in files]
    ctx = Context(files, limits, deadline)

    if reference_path is not None:
        ref = Path(reference_path).resolve()
        if ref.is_relative_to(root):
            ctx.reference_error = "Reference data cannot be loaded from inside the inspected project."
        else:
            try:
                ctx.reference = ReferenceStore(ref)
            except LOAD_ERRORS:
                ctx.reference_error = "The local reference data is missing, damaged, or unreadable."

    checks: list[CheckResult] = []
    secrets_failed = False
    for category, inspector in INSPECTORS:
        result = CheckResult(category)
        try:
            ctx.check_time()
            inspector(ctx, result)
        except InspectionTimeout:
            result.gap(None, f"{CATEGORY_NAMES[category]} ran out of time.")
            secrets_failed |= category == Category.SECRETS
        except Exception as exc:  # a failing inspector must never look clean
            result.gap(None, f"{CATEGORY_NAMES[category]} failed ({type(exc).__name__}).")
            secrets_failed |= category == Category.SECRETS
        kept = _limit_repeats(result.findings)
        if len(kept) < len(result.findings):
            result.note("Repeated matches of the same rule in one file were trimmed from the list.")
        result.findings = kept
        checks.append(result)

    media = [f for f in files if f.kind == "media"]
    if media:
        checks[1].note(f"{len(media)} image, font, audio or PDF files were checked for hidden programs only. "
                       "Their other contents were not inspected.")
    if any(f.truncated for f in media):
        checks[1].note("Only the beginning of some large media files was checked.")
    findings = [sanitize(f, ctx.secret_values) for check in checks for f in check.findings]
    if secrets_failed:
        for finding in findings:
            finding.snippet = None
            finding.detail = "Details hidden because secret masking could not finish."
    findings.sort(key=lambda f: (f.severity != Severity.HIGH, f.category, f.file, f.line or 0))
    for check in checks:
        check.gaps = [replace(g, file=g.file and mask_text(g.file, ctx.secret_values),
                              reason=mask_text(g.reason, ctx.secret_values)) for g in check.gaps]
        check.notes = [mask_text(n, ctx.secret_values) for n in check.notes]
    gaps = [replace(g, file=g.file and mask_text(g.file, ctx.secret_values)) for g in gaps]
    gaps += [g for check in checks for g in check.gaps]
    outcome, summary = assess(checks, findings, gaps)
    return Report(outcome, summary, findings, checks, gaps, len(files), DISCLAIMER,
                  code.coverage_notes(files), coverage(checks, gaps))
