"""Private temporary folders for downloaded project files."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from repoguard.retrieve.policy import RetrievalError

PREFIX = "repoguard-scan-"
_LOCK_NAME = re.compile(rf"^{PREFIX}[0-9a-f]{{16}}\.lock$")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def base_dir() -> Path:
    user = str(os.getuid()) if hasattr(os, "getuid") else "user"
    base = Path(tempfile.gettempdir()) / f"repoguard-{user}"
    base.mkdir(mode=0o700, exist_ok=True)
    info = base.lstat()
    if not stat.S_ISDIR(info.st_mode) or (hasattr(os, "getuid") and info.st_uid != os.getuid()):
        raise RetrievalError("RepoGuard's temporary folder is not safe to use.")
    os.chmod(base, 0o700)
    return base


def _try_lock(fd: int) -> bool:
    """Take an exclusive lock that the OS releases if the process dies."""
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _remove(path: Path) -> None:
    def retry(func, target, _exc):
        os.chmod(target, stat.S_IRWXU)
        func(target)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode):
        shutil.rmtree(path, onexc=retry)
    else:
        path.unlink()


def sweep_stale(base: Path) -> None:
    """Remove workspaces whose owning process is no longer running."""
    for lock in base.iterdir():
        if not _LOCK_NAME.match(lock.name):
            continue
        try:
            fd = os.open(lock, os.O_RDWR | _NOFOLLOW)
        except OSError:
            continue
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode) or not _try_lock(fd):
                continue
            _remove(lock.with_suffix(""))
            if os.name == "nt":
                os.close(fd)
                fd = -1
            lock.unlink(missing_ok=True)
        except OSError:
            pass
        finally:
            if fd >= 0:
                os.close(fd)


@contextmanager
def workspace(base: Path | None = None):
    base = base or base_dir()
    sweep_stale(base)
    root = base / f"{PREFIX}{secrets.token_hex(8)}"
    lock = root.with_name(root.name + ".lock")
    # Lock a pending file first, then publish it, so a sweeper never sees it unlocked.
    pending = base / f".pending-{root.name}"
    fd = os.open(pending, os.O_RDWR | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        if not _try_lock(fd):
            raise RetrievalError("Could not prepare RepoGuard's temporary folder.")
        if os.name == "nt":
            os.close(fd)
            os.replace(pending, lock)
            fd = os.open(lock, os.O_RDWR)
            if not _try_lock(fd):
                raise RetrievalError("Could not prepare RepoGuard's temporary folder.")
        else:
            os.link(pending, lock)
            pending.unlink()
        root.mkdir(mode=0o700)
        project = root / "project"
        project.mkdir(mode=0o700)
        yield root, project
    finally:
        _remove(root)
        if os.name == "nt":
            os.close(fd)
            fd = -1
        pending.unlink(missing_ok=True)
        lock.unlink(missing_ok=True)
        if fd >= 0:
            os.close(fd)


def safe_relative(name: str) -> PurePosixPath:
    """Validate an untrusted relative path from an archive or file listing."""
    if not name or len(name) > 1024 or "\x00" in name or "\\" in name or name.startswith("/"):
        raise RetrievalError("The project contains an unsafe file path.")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." or (os.name == "nt" and ":" in p)
                        or len(p.encode("utf-8", "surrogateescape")) > 255 for p in parts):
        raise RetrievalError("The project contains an unsafe file path.")
    return PurePosixPath(*parts)


def create_file(project: Path, relative: PurePosixPath):
    """Create a new non-executable file inside the project folder."""
    folder = project
    for part in relative.parts[:-1]:
        folder = folder / part
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            if folder.is_symlink() or not folder.is_dir():
                raise FileExistsError(part) from None
    target = folder / relative.parts[-1]
    if not target.resolve().is_relative_to(project.resolve()):
        raise RetrievalError("The project contains an unsafe file path.")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(target, flags, 0o600), "wb")
