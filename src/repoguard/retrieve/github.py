"""Downloads a public GitHub repository snapshot over HTTPS."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from repoguard.engine.model import Category, Gap, GapKind
from repoguard.engine.runner import file_gap
from repoguard.retrieve.archive import extract_tar_gz
from repoguard.retrieve.http_pin import HttpClient, check_status
from repoguard.retrieve.policy import Cancelled, RetrievalError, Target
from repoguard.retrieve.workspace import safe_relative

API = "https://api.github.com"
_SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_MISSING_GAPS = 20
UNVERIFIED = "RepoGuard could not verify that GitHub's archive contains every file in the repository."


def _unverified(reason: str) -> Gap:
    return Gap(None, None, f"{UNVERIFIED} {reason}", GapKind.FAILED, tuple(Category))


def _tree_paths(listing: dict) -> tuple[set[str], list[str]]:
    """File and submodule paths from a complete recursive Git tree listing."""
    entries = listing.get("tree")
    if listing.get("truncated") is not False:
        raise RetrievalError("GitHub did not return a complete file list.")
    if not isinstance(entries, list):
        raise RetrievalError("GitHub's file list could not be read.")
    files: set[str] = set()
    submodules: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str) \
                or entry.get("type") not in ("blob", "tree", "commit"):
            raise RetrievalError("GitHub's file list could not be read.")
        try:
            path = safe_relative(entry["path"]).as_posix()
        except RetrievalError:
            raise RetrievalError("GitHub's file list contains an unsupported file path.") from None
        if path != entry["path"] or path in seen:
            raise RetrievalError("GitHub's file list could not be read.")
        seen.add(path)
        if entry["type"] == "blob":
            files.add(path)
        elif entry["type"] == "commit":
            submodules.append(path)
    return files, submodules


def _completeness(target: Target, client: HttpClient, sha: str, members: set[str],
                  submodules_reported: bool) -> list[Gap]:
    """Compare the archive's members with the commit's full Git tree."""
    try:
        files, submodules = _tree_paths(client.get_json(f"{API}/repos/{target.repo}/git/trees/{sha}?recursive=1",
                                                        accept="application/vnd.github+json"))
    except Cancelled:
        raise
    except RetrievalError as exc:
        return [_unverified(str(exc))]
    gaps: list[Gap] = []
    missing = sorted(files - members)
    for path in missing[:MAX_MISSING_GAPS]:
        gaps.append(file_gap(path, "This file is in the repository but was left out of GitHub's archive."))
    if len(missing) > MAX_MISSING_GAPS:
        gaps.append(Gap(None, None, f"{len(missing) - MAX_MISSING_GAPS} more files were left out of "
                                    "GitHub's archive.", GapKind.UNSUPPORTED, tuple(Category)))
    if members - files:
        gaps.append(_unverified("The archive contains files that GitHub's file list does not."))
    if submodules and not submodules_reported:
        gaps.append(Gap(None, sorted(submodules)[0], "Git submodules are not downloaded or inspected.",
                        GapKind.UNSUPPORTED))
    return gaps


def retrieve(target: Target, client: HttpClient, root: Path, project: Path) -> tuple[list[Gap], list[str]]:
    meta = client.get_json(f"{API}/repos/{target.repo}", accept="application/vnd.github+json")
    if meta.get("private") is not False:
        raise RetrievalError("Only public GitHub repositories are supported.")
    ref = target.ref or meta.get("default_branch")
    if not isinstance(ref, str) or not ref or len(ref) > 255:
        raise RetrievalError("Could not determine which version of the repository to inspect.")
    response, body = client.get_bytes(f"{API}/repos/{target.repo}/commits/{quote(ref, safe='')}", 1024,
                                      accept="application/vnd.github.sha")
    check_status(response)
    sha = body.decode("ascii", "replace").strip()
    if not _SHA.match(sha):
        raise RetrievalError("Could not determine which version of the repository to inspect.")

    archive = root / "download.tar.gz"
    with open(archive, "xb") as sink:
        check_status(client.fetch(f"https://codeload.github.com/{target.repo}/tar.gz/{sha}", sink,
                                  client.budget.limits.max_download_bytes))
    members: set[str] = set()
    gaps = extract_tar_gz(archive, project, client.budget, members=members)
    archive.unlink()

    notes = [f"Inspected GitHub repository {target.repo} at commit {sha[:12]}."]
    has_gitmodules = (project / ".gitmodules").is_file()
    gaps += _completeness(target, client, sha, members, has_gitmodules)
    if has_gitmodules:
        gaps.append(Gap(None, ".gitmodules", "Git submodules are not downloaded or inspected.", GapKind.UNSUPPORTED))
    attributes = project / ".gitattributes"
    if attributes.is_file() and attributes.stat().st_size < 1024 * 1024 \
            and b"filter=lfs" in attributes.read_bytes():
        gaps.append(Gap(None, ".gitattributes", "Files stored with Git LFS are not downloaded or inspected.", GapKind.UNSUPPORTED))
    return gaps, notes
