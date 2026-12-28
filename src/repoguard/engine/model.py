"""Data shapes shared by the inspection engine."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from repoguard.reference.store import ReferenceStore


class Category(StrEnum):
    MALWARE = "malware"
    VULNERABILITIES = "vulnerabilities"
    SECRETS = "secrets"
    CODE = "code"


CATEGORY_NAMES = {
    Category.MALWARE: "Malware indicators",
    Category.VULNERABILITIES: "Known vulnerabilities",
    Category.SECRETS: "Exposed secrets",
    Category.CODE: "Suspicious code and permissions",
}


class Severity(StrEnum):
    HIGH = "high"
    CAUTION = "caution"


class Certainty(StrEnum):
    CONFIRMED = "confirmed_match"
    POTENTIAL = "potential_indicator"
    UNCERTAIN = "uncertain"


class Outcome(StrEnum):
    NO_KNOWN_ISSUES = "NO KNOWN ISSUES DETECTED"
    USE_CAUTION = "USE CAUTION"
    HIGH_RISK = "HIGH RISK INDICATORS DETECTED"
    INCOMPLETE = "SCAN INCOMPLETE"


class CheckStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class Limits:
    max_files: int = 4000
    max_total_bytes: int = 300 * 1024 * 1024
    max_text_bytes: int = 1024 * 1024
    max_lockfile_bytes: int = 15 * 1024 * 1024
    max_pickle_bytes: int = 15 * 1024 * 1024
    max_safetensors_header: int = 2 * 1024 * 1024
    max_binary_scan_bytes: int = 15 * 1024 * 1024
    timeout_seconds: float = 45.0
    hard_timeout_grace: float = 5.0
    max_memory_bytes: int = 2 * 1024 * 1024 * 1024


@dataclass(frozen=True)
class ProjectFile:
    """A file's contents held as inert bytes."""

    path: str
    data: bytes
    size: int
    truncated: bool
    kind: str  # text, binary, media, pickle, safetensors, model_unsupported, archive
    text: str | None = None

    @property
    def name(self) -> str:
        return self.path.rsplit("/", 1)[-1].lower()

    @property
    def suffix(self) -> str:
        name = self.name
        return name[name.rfind(".") :] if "." in name.lstrip(".") else ""


@dataclass
class Finding:
    category: Category
    rule_id: str
    title: str
    severity: Severity
    certainty: Certainty
    file: str
    line: int | None
    snippet: str | None
    detail: str
    explanation: str
    why_it_matters: str
    consequences: str
    next_step: str
    limitations: str
    references: list[str] = field(default_factory=list)


class GapKind(StrEnum):
    FAILED = "failed"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"


class CoverageStatus(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True)
class Gap:
    """Something that was not inspected."""

    category: Category | None
    file: str | None
    reason: str
    kind: GapKind = GapKind.FAILED
    # Categories a category-less gap affects. None means this could not be determined.
    affects: tuple[Category, ...] | None = None

    @property
    def categories(self) -> tuple[Category, ...] | None:
        return (self.category,) if self.category else self.affects


@dataclass
class Coverage:
    category: Category
    status: CoverageStatus
    gaps: list[Gap] = field(default_factory=list)


@dataclass
class CheckResult:
    category: Category
    status: CheckStatus = CheckStatus.COMPLETE
    findings: list[Finding] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def gap(self, file: str | None, reason: str, kind: GapKind = GapKind.FAILED) -> None:
        self.gaps.append(Gap(self.category, file, reason, kind))
        self.status = CheckStatus.INCOMPLETE

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)


@dataclass
class Report:
    outcome: Outcome
    summary: str
    findings: list[Finding]
    checks: list[CheckResult]
    gaps: list[Gap]
    files_seen: int
    disclaimer: str
    notes: list[str] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)

    @property
    def high_risk_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == Severity.HIGH]

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Report":
        def finding(d: dict) -> Finding:
            return Finding(**{**d, "category": Category(d["category"]), "severity": Severity(d["severity"]),
                              "certainty": Certainty(d["certainty"])})

        def gap(d: dict) -> Gap:
            affects = d.get("affects")
            return Gap(Category(d["category"]) if d["category"] else None, d["file"], d["reason"],
                       GapKind(d["kind"]), None if affects is None else tuple(Category(c) for c in affects))

        checks = [CheckResult(Category(c["category"]), CheckStatus(c["status"]),
                              [finding(f) for f in c["findings"]], [gap(g) for g in c["gaps"]],
                              list(c["notes"])) for c in data["checks"]]
        return cls(Outcome(data["outcome"]), data["summary"], [finding(f) for f in data["findings"]],
                   checks, [gap(g) for g in data["gaps"]], int(data["files_seen"]), data["disclaimer"],
                   list(data.get("notes", [])),
                   [Coverage(Category(c["category"]), CoverageStatus(c["status"]), [gap(g) for g in c["gaps"]])
                    for c in data.get("coverage", [])])


class InspectionTimeout(Exception):
    pass


@dataclass
class Context:
    files: list[ProjectFile]
    limits: Limits
    deadline: float
    reference: ReferenceStore | None = None
    reference_error: str | None = None
    secret_values: set[str] = field(default_factory=set)

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise InspectionTimeout
