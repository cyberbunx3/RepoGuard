"""Builds findings and masks sensitive values."""

from __future__ import annotations

import re

from repoguard.engine.model import Certainty, Finding, ProjectFile, Severity
from repoguard.knowledge import load_rules

MASK = "********"
MAX_SNIPPET = 200
MAX_EVIDENCE_LINES = 12
MAX_EVIDENCE_LINE = 150
OMITTED = "…"
_NUMBERED = re.compile(r"(\d+) \| (.*)")
_KEY_BODY = re.compile(r"^[A-Za-z0-9+/=]{40,}$")
_URL_PASSWORD = re.compile(r"(://[^\s:/@'\"]+:)[^\s@/'\"]+@")


def mask_text(text: str, secrets: set[str]) -> str:
    for value in sorted(secrets, key=len, reverse=True):
        if value:
            text = text.replace(value, MASK)
    return _URL_PASSWORD.sub(rf"\1{MASK}@", text)


def make_finding(
    rule_id: str,
    file: ProjectFile,
    line: int | None = None,
    detail: str = "",
    *,
    severity: Severity | None = None,
    certainty: Certainty | None = None,
    references: list[str] | None = None,
    snippet: str | None = None,
) -> Finding:
    rule = load_rules()[rule_id]
    if snippet is None and line is not None and file.text is not None:
        lines = file.text.splitlines()
        if 1 <= line <= len(lines):
            snippet = lines[line - 1]
    return Finding(
        category=rule["category"],
        rule_id=rule_id,
        title=rule["title"],
        severity=severity or Severity(rule["severity"]),
        certainty=certainty or Certainty(rule["certainty"]),
        file=file.path,
        line=line,
        snippet=snippet,
        detail=detail,
        explanation=rule["explanation"],
        why_it_matters=rule["why_it_matters"],
        consequences=rule["consequences"],
        next_step=rule["next_step"],
        limitations=rule["limitations"],
        references=[*rule["references"], *(references or [])],
    )


def numbered_evidence(lines: list[str], first: int, last: int, focus: int) -> str:
    """Original lines first..last (0-based), each with its line number, bounded around focus."""
    chosen = list(range(first, min(last, first + MAX_EVIDENCE_LINES - 1) + 1))
    if last - first + 1 > MAX_EVIDENCE_LINES and focus > first + MAX_EVIDENCE_LINES - 2:
        start = min(max(first + 1, focus - 3), last - MAX_EVIDENCE_LINES + 2)
        chosen = [first, *range(start, start + MAX_EVIDENCE_LINES - 1)]
    rows, previous = [], first - 1
    for index in chosen:
        if index != previous + 1:
            rows.append(OMITTED)
        rows.append(f"{index + 1} | {lines[index]}")
        previous = index
    if previous < last:
        rows.append(OMITTED)
    return "\n".join(rows)


def is_numbered_evidence(snippet: str) -> bool:
    rows = snippet.split("\n")
    return len(rows) > 1 and all(row == OMITTED or _NUMBERED.fullmatch(row) for row in rows)


def _sanitize_evidence(snippet: str, secrets: set[str]) -> str:
    rows = []
    for row in snippet.split("\n")[:MAX_EVIDENCE_LINES + 2]:
        if row == OMITTED:
            rows.append(row)
            continue
        number, body = _NUMBERED.fullmatch(row).groups()
        body = mask_text(body, secrets).rstrip()
        if _KEY_BODY.match(body.strip().removesuffix("\\").strip()):
            body = MASK
        if len(body) > MAX_EVIDENCE_LINE:
            body = body[:MAX_EVIDENCE_LINE] + "…"
        rows.append(f"{number} | {body}")
    return "\n".join(rows)


def sanitize(finding: Finding, secrets: set[str]) -> Finding:
    """Mask secrets in every free-text field before a finding leaves the engine."""
    finding.file = mask_text(finding.file, secrets)
    finding.detail = mask_text(finding.detail, secrets)
    finding.references = [mask_text(ref, secrets) for ref in finding.references]
    if finding.snippet is not None and is_numbered_evidence(finding.snippet):
        finding.snippet = _sanitize_evidence(finding.snippet, secrets)
    elif finding.snippet is not None:
        snippet = mask_text(finding.snippet, secrets).strip()
        if _KEY_BODY.match(snippet):
            snippet = MASK
        if len(snippet) > MAX_SNIPPET:
            snippet = snippet[:MAX_SNIPPET] + "…"
        finding.snippet = snippet
    return finding


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1
