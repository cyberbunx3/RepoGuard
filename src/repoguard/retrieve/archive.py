"""Extracts a .tar.gz archive as inert data with strict limits."""

from __future__ import annotations

import gzip
import tarfile
import zlib
from pathlib import Path

from repoguard.engine.model import Gap, GapKind
from repoguard.engine.runner import file_gap
from repoguard.retrieve.policy import Budget, RetrievalError
from repoguard.retrieve.workspace import create_file, safe_relative

CHUNK = 64 * 1024


class _BoundedStream:
    """Caps how many decompressed bytes can be read from a stream."""

    def __init__(self, stream, limit: int, budget: Budget):
        self._stream, self._limit, self._budget, self.read_bytes = stream, limit, budget, 0

    def read(self, size: int = -1) -> bytes:
        self._budget.check()
        data = self._stream.read(size)
        self.read_bytes += len(data)
        if self.read_bytes > self._limit:
            raise RetrievalError("The project archive expands beyond RepoGuard's limits.")
        return data


def extract_tar_gz(archive: Path, project: Path, budget: Budget, strip_root: bool = True,
                   members: set[str] | None = None) -> list[Gap]:
    limits = budget.limits
    compressed = max(archive.stat().st_size, 1)
    # Small archives may legitimately compress well, so allow a floor before the ratio applies.
    cap = min(limits.max_extracted_bytes, max(compressed * limits.max_expansion_ratio, 10 * 1024 * 1024))
    gaps: list[Gap] = []
    count = 0
    try:
        with gzip.open(archive, "rb") as raw:
            stream = _BoundedStream(raw, cap, budget)
            with tarfile.open(fileobj=stream, mode="r|") as tar:
                for member in tar:
                    budget.check()
                    relative = safe_relative(member.name)
                    if strip_root:
                        if len(relative.parts) == 1:
                            if member.isdir():
                                continue
                            raise RetrievalError("The project archive has an unexpected layout.")
                        relative = relative.relative_to(relative.parts[0])
                    if member.isdir():
                        continue
                    count += 1
                    if count > limits.max_files:
                        raise RetrievalError(f"The project has more than {limits.max_files} files.")
                    name = relative.as_posix()
                    if members is not None:
                        members.add(name)
                    if member.issym() or member.islnk():
                        gaps.append(Gap(None, name, "Links inside the project are not followed.", GapKind.UNSUPPORTED))
                        continue
                    if not member.isreg():
                        gaps.append(Gap(None, name, "Special files are not inspected.", GapKind.UNSUPPORTED))
                        continue
                    if member.size > limits.max_file_bytes:
                        gaps.append(file_gap(name, "This file is too large to inspect."))
                        continue
                    source = tar.extractfile(member)
                    try:
                        target = create_file(project, relative)
                    except FileExistsError:
                        gaps.append(file_gap(name, "This file name conflicts with another file."))
                        continue
                    with target:
                        written = 0
                        while chunk := source.read(CHUNK):
                            written += len(chunk)
                            if written > limits.max_file_bytes:
                                raise RetrievalError("The project archive contains an oversized file.")
                            target.write(chunk)
    except (tarfile.TarError, EOFError, zlib.error, gzip.BadGzipFile, UnicodeError, ValueError):
        raise RetrievalError("The project archive is damaged or unreadable.") from None
    except OSError:
        raise RetrievalError("The project archive could not be unpacked.") from None
    return gaps
