"""Downloads a public GitHub repository snapshot over HTTPS."""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

from repoguard.engine.model import Gap, GapKind
from repoguard.retrieve.archive import extract_tar_gz
from repoguard.retrieve.http_pin import HttpClient, check_status
from repoguard.retrieve.policy import RetrievalError, Target

API = "https://api.github.com"
_SHA = re.compile(r"^[0-9a-f]{40}$")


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
    gaps = extract_tar_gz(archive, project, client.budget)
    archive.unlink()

    notes = [f"Inspected GitHub repository {target.repo} at commit {sha[:12]}."]
    if (project / ".gitmodules").is_file():
        gaps.append(Gap(None, ".gitmodules", "Git submodules are not downloaded or inspected.", GapKind.UNSUPPORTED))
    attributes = project / ".gitattributes"
    if attributes.is_file() and attributes.stat().st_size < 1024 * 1024 \
            and b"filter=lfs" in attributes.read_bytes():
        gaps.append(Gap(None, ".gitattributes", "Files stored with Git LFS are not downloaded or inspected.", GapKind.UNSUPPORTED))
    return gaps, notes
