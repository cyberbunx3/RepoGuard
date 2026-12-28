"""Formats a report as plain terminal text."""

from __future__ import annotations

import textwrap
import unicodedata

from repoguard.engine.model import (
    CATEGORY_NAMES, Category, Certainty, CoverageStatus, Finding, GapKind, Outcome, Report, Severity,
)
from repoguard.report import is_numbered_evidence

WIDTH = 88
MAX_GAPS = 25
SEVERITY = {Severity.HIGH: "High risk", Severity.CAUTION: "Caution"}
CERTAINTY = {Certainty.CONFIRMED: "Confirmed match", Certainty.POTENTIAL: "Possible indicator",
             Certainty.UNCERTAIN: "Uncertain"}
COVERAGE = {CoverageStatus.COMPLETE: "Checked", CoverageStatus.INCOMPLETE: "Incomplete",
            CoverageStatus.UNCERTAIN: "Uncertain"}
GAP_KIND = {GapKind.FAILED: "Failed", GapKind.UNAVAILABLE: "Unavailable", GapKind.UNSUPPORTED: "Not supported"}


def clean(value: object) -> str:
    """Remove control and invisible formatting characters from untrusted text."""
    out = []
    for ch in str(value):
        if ch in "\t\n\r":
            out.append(" ")
        elif unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}:
            out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def _clean_field(label: str, value: str) -> str:
    if label == "Code" and is_numbered_evidence(value):
        return "\n".join(clean(row.replace("\t", "    ")) for row in value.split("\n"))
    return clean(value)


def _shared_failure(report: Report) -> str | None:
    """The one reason that stopped every check before any file was inspected."""
    gaps = report.gaps
    if report.files_seen or report.findings or not gaps:
        return None
    reason = gaps[0].reason
    if any(g.file or g.kind != GapKind.FAILED or g.reason != reason or g.category is None for g in gaps):
        return None
    return reason if {g.category for g in gaps} == set(Category) else None


def _wrap(text: str, indent: str = "", first: str | None = None) -> str:
    return textwrap.fill(text, WIDTH, initial_indent=indent if first is None else first,
                         subsequent_indent=indent, break_on_hyphens=False)


def _finding_view(finding: Finding) -> dict:
    where = clean(finding.file) + (f", line {finding.line}" if finding.line else "")
    fields = [("Category", CATEGORY_NAMES[finding.category]), ("Where", where)]
    if finding.detail:
        fields.append(("Found", finding.detail))
    if finding.snippet:
        fields.append(("Code", finding.snippet))
    fields += [
        ("What this means", finding.explanation),
        ("Why it matters", finding.why_it_matters),
        ("What could happen", finding.consequences),
        ("What to do next", finding.next_step),
        ("Certainty", f"{CERTAINTY[finding.certainty]}. {finding.limitations}"),
        ("Rule", ", ".join([finding.rule_id, *finding.references])),
    ]
    return {"severity": finding.severity.value, "severity_label": SEVERITY[finding.severity],
            "title": clean(finding.title), "fields": [[label, _clean_field(label, value)] for label, value in fields]}


def view(report: Report) -> dict:
    """Display-ready report content shared by the command line and browser."""
    incomplete = []
    shared = _shared_failure(report) if report.outcome == Outcome.INCOMPLETE else None
    if shared is not None:
        incomplete.append(f"Why it is incomplete: {clean(shared)}")
        if shared == "The project was not found or is not public.":
            incomplete.append("The repository may not exist, may be private, or may need access that "
                              "RepoGuard does not have. Check that the link is correct and opens in your browser.")
    elif report.outcome == Outcome.INCOMPLETE:
        counts = {kind: sum(g.kind == kind for g in report.gaps) for kind in GapKind}
        parts = [f"{n} {GAP_KIND[k].lower()}" for k, n in counts.items() if n]
        reason = ", ".join(parts) if parts else "a required check did not finish"
        incomplete.append(f"Why it is incomplete: {reason}. See \"What was not inspected\" below.")
        if report.high_risk_findings:
            incomplete.append(f"High-risk findings: {len(report.high_risk_findings)} (listed first).")

    gaps = [] if shared is None else [f"Failed - {clean(shared)} (all checks)"]
    for gap in [] if shared is not None else report.gaps[:MAX_GAPS]:
        target = f"{clean(gap.file)}: " if gap.file else ""
        if gap.categories is None:
            scope = " (affected checks unknown)"
        else:
            scope = f" ({', '.join(CATEGORY_NAMES[c] for c in gap.categories)})"
        gaps.append(f"{GAP_KIND[gap.kind]} - {target}{clean(gap.reason)}{scope}")
    if shared is None and len(report.gaps) > MAX_GAPS:
        gaps.append(f"...and {len(report.gaps) - MAX_GAPS} more.")

    return {
        "outcome": report.outcome.value,
        "outcome_key": report.outcome.name.lower(),
        "summary": clean(report.summary),
        "incomplete": incomplete,
        "coverage": [[CATEGORY_NAMES[c.category], COVERAGE[c.status], c.status.value] for c in report.coverage],
        "files_seen": report.files_seen,
        "findings": [_finding_view(f) for f in report.findings],
        "gaps": gaps,
        "notes": [clean(n) for n in [*report.notes, *(n for check in report.checks for n in check.notes)]],
        "disclaimer": clean(report.disclaimer),
    }


def render(report: Report) -> str:
    data = view(report)
    lines = ["", f"Result: {data['outcome']}", _wrap(data["summary"])]
    lines += [_wrap(line) for line in data["incomplete"]]

    lines += ["", "Coverage"]
    lines += [f"  {name:<34}{status}" for name, status, _ in data["coverage"]]
    lines.append(f"  Files inspected: {data['files_seen']}")

    lines += ["", f"Findings ({len(data['findings'])})"]
    if not data["findings"]:
        lines.append("  No findings were reported.")
    for number, finding in enumerate(data["findings"], 1):
        lines.append(_wrap(f"[{finding['severity_label']}] {finding['title']}", "   ", f"{number}. "))
        for label, value in finding["fields"]:
            if label == "Code" and "\n" in value:
                lines += ["    Code:", *(f"      {row}" for row in value.split("\n"))]
            else:
                lines.append(_wrap(value, " " * 4, f"    {label}: "))
        lines.append("")

    for title, items in (("What was not inspected", data["gaps"]), ("Notes and limitations", data["notes"])):
        if items:
            lines += ["", title, *(_wrap(item, "    ", "  - ") for item in items)]

    lines += ["", _wrap(data["disclaimer"]), ""]
    return "\n".join(lines)
