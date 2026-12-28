"""The single inspection path shared by every interface."""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Callable

from repoguard.engine.assess import assess, coverage
from repoguard.engine.model import Limits, Report
from repoguard.reference.store import MANIFEST, default_dir
from repoguard.retrieve import github, huggingface
from repoguard.retrieve.http_pin import HttpClient
from repoguard.retrieve.policy import Budget, Cancelled, RetrievalError, RetrievalLimits, parse_target
from repoguard.retrieve.workspace import workspace
from repoguard.workers.inspection import _incomplete, inspect_folder


def inspect_url(url: str, reference_path: str | os.PathLike | None = None,
                limits: Limits = Limits(), retrieval_limits: RetrievalLimits = RetrievalLimits(),
                cancel: threading.Event | None = None, *,
                client_factory: Callable[[str, Budget], HttpClient] = HttpClient,
                workspace_base: Path | None = None,
                on_progress: Callable[[str], None] | None = None) -> Report:
    """Retrieve a public project into a temporary folder, inspect it, and clean up.

    Raises RetrievalError for invalid links and Cancelled when cancelled.
    Retrieval failures return a SCAN INCOMPLETE report.
    """
    target = parse_target(url)
    budget = Budget(retrieval_limits, cancel or threading.Event())
    progress = on_progress or (lambda message: None)
    with workspace(workspace_base) as (root, project):
        progress("Downloading the project")
        try:
            client = client_factory(target.source, budget)
            remote_sizes: dict[str, int] = {}
            if target.source == "github":
                gaps, notes = github.retrieve(target, client, root, project)
            else:
                gaps, notes, remote_sizes = huggingface.retrieve(target, client, project, limits)
            budget.check()
        except Cancelled:
            raise
        except RetrievalError as exc:
            return _incomplete(str(exc))
        progress("Inspecting files")
        if reference_path is None:
            local = default_dir()
            reference_path = local if (local / MANIFEST).exists() else None
        report = inspect_folder(project, reference_path, limits, remote_sizes, budget.cancel)
        if budget.cancel.is_set():
            raise Cancelled("The inspection was cancelled.")

    report.gaps = [*gaps, *report.gaps]
    report.notes = [*notes, *report.notes]
    report.outcome, report.summary = assess(report.checks, report.findings, report.gaps)
    report.coverage = coverage(report.checks, report.gaps)
    return report
