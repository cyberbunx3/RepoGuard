"""OSV source registry parsing and the reviewed license table."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

ECOSYSTEMS = ("PyPI", "npm", "crates.io")
VULNERABILITIES = "vulnerabilities"
MALICIOUS = "malicious"
CAPABILITIES = (VULNERABILITIES, MALICIOUS)
MALICIOUS_SOURCE = "malicious-packages"
MAX_REGISTRY_BYTES = 1024 * 1024


class ReferenceDataError(Exception):
    """A reference-data failure with a message safe to show the user."""


@dataclass(frozen=True)
class License:
    origin: str  # the registry repo_url or rest_api_url that was reviewed
    link: str
    spdx: str
    url: str
    notice: str
    verified: str = "2026-12-27"
    record_licenses: tuple[str, ...] = ()


_CC_BY = "Licensed under CC-BY 4.0 (https://creativecommons.org/licenses/by/4.0/). " \
         "RepoGuard reformats these records and keeps only the fields used for inspection."

# Each entry was checked against the upstream project's own license and OSV's published list.
LICENSES = {
    "ghsa": License(
        "https://github.com/github/advisory-database.git",
        "https://github.com/github/advisory-database/blob/main/", "CC-BY-4.0",
        "https://github.com/github/advisory-database/blob/main/LICENSE.md",
        f"GitHub Advisory Database, GitHub, Inc. {_CC_BY}"),
    "python": License(
        "https://github.com/pypa/advisory-database",
        "https://github.com/pypa/advisory-database/blob/main/", "CC-BY-4.0",
        "https://github.com/pypa/advisory-database/blob/main/LICENSE",
        f"Python Packaging Advisory Database, PyPA. {_CC_BY}"),
    "rust": License(
        "https://github.com/rustsec/advisory-db.git",
        "https://github.com/rustsec/advisory-db/blob/osv/", "CC0-1.0",
        "https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt",
        "RustSec Advisory Database, dedicated to the public domain under CC0 1.0. Content adapted from "
        f"the GitHub Advisory Database: {_CC_BY}",
        record_licenses=("CC0-1.0", "CC-BY-4.0")),
    "eef": License(
        "https://cna.erlef.org/osv/all.json",
        "https://cna.erlef.org/osv/", "CC-BY-4.0",
        "https://cna.erlef.org/data-licensing",
        f"EEF CNA, Erlang Ecosystem Foundation. {_CC_BY}"),
    "malicious-packages": License(
        "https://github.com/ossf/malicious-packages.git",
        "https://github.com/ossf/malicious-packages/blob/main/", "Apache-2.0",
        "https://github.com/ossf/malicious-packages/blob/main/LICENSE",
        "OpenSSF Malicious Packages, licensed under the Apache License 2.0 "
        "(https://www.apache.org/licenses/LICENSE-2.0). RepoGuard reformats these records and keeps "
        "only the fields used for inspection."),
}


# Verified package-name corrections for excluded records. Each applies only when the record's
# GIT range names the upstream repository that the registry package itself publishes.
# PyPI's regex project links to github.com/mrabarnett/mrab-regex, whose pyproject.toml names it regex.
PACKAGE_ALIASES = {
    ("PyPI", "mrab-regex", "https://github.com/mrabarnett/mrab-regex"): "regex",
}


@dataclass(frozen=True)
class Source:
    name: str
    prefixes: tuple[str, ...]
    ecosystems: tuple[str, ...]
    link: str
    origin: str

    @property
    def capability(self) -> str:
        return MALICIOUS if self.name == MALICIOUS_SOURCE else VULNERABILITIES

    @property
    def license(self) -> License | None:
        found = LICENSES.get(self.name)
        if found and found.origin == self.origin and found.link == self.link:
            return found
        return None


_ENTRY = re.compile(r"- name:\s*(.+)")
_FIELD = re.compile(r"  ([a-z_]+):\s*(.*)")
_SCALAR = re.compile(r"'([^'\\]*)'\s*(?:#.*)?")
_LIST = re.compile(r"\[([^\[\]]*)\]\s*(?:#.*)?")
_ITEM = re.compile(r"\s*'([^'\\]+)'\s*")
_WANTED = {"name", "db_prefix", "accepted_ecosystems", "link", "repo_url", "rest_api_url", "bucket"}


def _scalar(value: str) -> str:
    m = _SCALAR.fullmatch(value)
    if not m:
        raise ReferenceDataError("The OSV source registry has an unexpected format.")
    return m[1]


def _list(value: str) -> tuple[str, ...]:
    m = _LIST.fullmatch(value)
    if not m:
        raise ReferenceDataError("The OSV source registry has an unexpected format.")
    if not m[1].strip():
        return ()
    items = []
    for part in m[1].split(","):
        item = _ITEM.fullmatch(part)
        if not item:
            raise ReferenceDataError("The OSV source registry has an unexpected format.")
        items.append(item[1])
    return tuple(items)


def git_blob_sha(raw: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw, usedforsecurity=False).hexdigest()


@dataclass
class Registry:
    raw: bytes
    sources: tuple[Source, ...]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.raw).hexdigest()

    def source_name(self, record_id: str) -> str:
        matches = [s.name for s in self.sources if record_id.startswith(s.prefixes)]
        return matches[0] if len(matches) == 1 else ("ambiguous" if matches else "unknown")

    def classify(self, record_id: str, ecosystem: str) -> tuple[Source | None, str, tuple[str, ...]]:
        """Return (source, "", ()) or (None, reason, capabilities affected)."""
        matches = [s for s in self.sources if record_id.startswith(s.prefixes)]
        if not matches:
            return None, "unknown_source", CAPABILITIES
        if len(matches) > 1:
            return None, "ambiguous_source", tuple(sorted({s.capability for s in matches}))
        source = matches[0]
        if ecosystem not in source.ecosystems and "*" not in source.ecosystems:
            return None, "ecosystem_mismatch", (source.capability,)
        if source.license is None:
            return None, "unverified_license", (source.capability,)
        return source, "", ()


def parse_registry(raw: bytes) -> Registry:
    """Parse the flat subset of YAML used by OSV's source.yaml, rejecting anything else."""
    if len(raw) > MAX_REGISTRY_BYTES:
        raise ReferenceDataError("The OSV source registry is too large.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ReferenceDataError("The OSV source registry is unreadable.") from None
    entries: list[dict[str, str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or (line == "---" and not entries):
            continue
        if m := _ENTRY.fullmatch(line):
            entries.append({"name": m[1]})
        elif entries and (m := _FIELD.fullmatch(line)):
            if m[1] in entries[-1]:
                raise ReferenceDataError("The OSV source registry has a repeated field.")
            entries[-1][m[1]] = m[2]
        else:
            raise ReferenceDataError("The OSV source registry has an unexpected format.")
    if not entries:
        raise ReferenceDataError("The OSV source registry is empty.")
    sources = []
    for entry in entries:
        fields = {k: v for k, v in entry.items() if k in _WANTED}
        if not {"name", "db_prefix", "accepted_ecosystems", "link"} <= fields.keys():
            raise ReferenceDataError("The OSV source registry is missing required fields.")
        origins = [_scalar(fields[k]) for k in ("repo_url", "rest_api_url", "bucket") if k in fields]
        prefixes = _list(fields["db_prefix"])
        if not prefixes or len(origins) > 1:
            raise ReferenceDataError("The OSV source registry has an unexpected entry.")
        sources.append(Source(_scalar(fields["name"]), prefixes, _list(fields["accepted_ecosystems"]),
                              _scalar(fields["link"]), origins[0] if origins else ""))
    if len({s.name for s in sources}) != len(sources):
        raise ReferenceDataError("The OSV source registry repeats a source.")
    return Registry(raw, tuple(sources))
