"""Chooses the overall assessment outcome."""

from __future__ import annotations

from repoguard.engine.model import (
    Category, CheckResult, CheckStatus, Coverage, CoverageStatus, Finding, Gap, Outcome, Severity,
)

DISCLAIMER = (
    "RepoGuard only reports what its checks can see. A result with no known issues is not proof "
    "that a project is safe. Stay cautious before installing or running unfamiliar software."
)

SUMMARIES = {
    Outcome.NO_KNOWN_ISSUES: "The completed checks did not find known indicators. This is not a guarantee of safety.",
    Outcome.USE_CAUTION: "Some indicators deserve a closer look before you trust this project.",
    Outcome.HIGH_RISK: "Significant security indicators were found. Avoid downloading or trusting this project until they are investigated.",
    Outcome.INCOMPLETE: "Some required checks could not be completed, so this inspection is incomplete.",
}


def assess(checks: list[CheckResult], findings: list[Finding], gaps: list[Gap]) -> tuple[Outcome, str]:
    seen = {check.category for check in checks}
    incomplete = bool(gaps) or seen != set(Category) or any(
        check.status == CheckStatus.INCOMPLETE for check in checks)
    high = any(f.severity == Severity.HIGH for f in findings)
    if incomplete:
        outcome = Outcome.INCOMPLETE
    elif high:
        outcome = Outcome.HIGH_RISK
    elif findings:
        outcome = Outcome.USE_CAUTION
    else:
        outcome = Outcome.NO_KNOWN_ISSUES
    summary = SUMMARIES[outcome]
    if outcome == Outcome.INCOMPLETE and high:
        summary += " High-risk indicators were also found and are listed first."
    return outcome, summary


def coverage(checks: list[CheckResult], gaps: list[Gap]) -> list[Coverage]:
    """Summarize what each category covered, including files skipped before inspection."""
    by_category = {check.category: check for check in checks}
    summary = []
    for category in Category:
        check = by_category.get(category)
        direct = [g for g in gaps if g.categories is not None and category in g.categories]
        unknown = [g for g in gaps if g.categories is None]
        if check is None or check.status == CheckStatus.INCOMPLETE or direct:
            status = CoverageStatus.INCOMPLETE
        elif unknown:
            status = CoverageStatus.UNCERTAIN
        else:
            status = CoverageStatus.COMPLETE
        summary.append(Coverage(category, status, [*direct, *unknown]))
    return summary
