"""Runs an inspection in a separate RepoGuard process with a hard deadline."""

from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
import threading
from dataclasses import asdict
from functools import cache
from pathlib import Path

from repoguard.engine.assess import DISCLAIMER, assess, coverage
from repoguard.engine.model import Category, CheckResult, Limits, Report

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
_BOOTSTRAP = (
    "import sys; sys.path.insert(0, sys.argv[1]); "
    "from repoguard.workers.inspection import main; main()"
)
MAX_OUTPUT_BYTES = 50 * 1024 * 1024
MEMORY_POLL_SECONDS = 0.05


def _worker_command() -> list[str]:
    # -I keeps the current folder and environment variables off Python's import path.
    return [sys.executable, "-I", "-B", "-c", _BOOTSTRAP, str(PACKAGE_ROOT)]


def _worker_env() -> dict[str, str]:
    keep = ("SYSTEMROOT", "TMPDIR", "TEMP", "TMP")
    return {k: os.environ[k] for k in keep if k in os.environ}


def _limit_memory(limit: int) -> None:
    """Kernel-enforced address-space cap. Only Linux reliably supports this."""
    if not sys.platform.startswith("linux"):
        return
    import resource
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    value = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
    resource.setrlimit(resource.RLIMIT_AS, (value, value))


def process_memory(pid: int) -> int | None:
    """Bytes of memory used by another process, or None if it cannot be read."""
    try:
        if sys.platform.startswith("linux"):
            pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
            return pages * os.sysconf("SC_PAGE_SIZE")
        if sys.platform == "darwin":
            info = (ctypes.c_uint64 * 64)()
            if _libproc().proc_pid_rusage(pid, 2, ctypes.byref(info)) != 0:
                return None
            return max(info[8], info[9])  # resident size, physical footprint
        if sys.platform == "win32":
            return _windows_memory(pid)
    except (OSError, ValueError, IndexError, AttributeError):
        return None
    return None


@cache
def _libproc():
    return ctypes.CDLL("/usr/lib/libproc.dylib")


def _windows_memory(pid: int) -> int | None:
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "a", "b", "c", "d",
                                           "PagefileUsage", "PeakPagefileUsage")]

    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = wintypes.HANDLE
    handle = kernel32.OpenProcess(0x1000 | 0x0010, False, pid)
    if not handle:
        return None
    try:
        counters = Counters(cb=ctypes.sizeof(Counters))
        if not kernel32.K32GetProcessMemoryInfo(wintypes.HANDLE(handle), ctypes.byref(counters), counters.cb):
            return None
        return max(counters.WorkingSetSize, counters.PagefileUsage)
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def _monitor_memory(worker: subprocess.Popen, limit: int, done: threading.Event,
                    exceeded: threading.Event, cancel: threading.Event | None = None) -> None:
    while not done.wait(MEMORY_POLL_SECONDS):
        if cancel is not None and cancel.is_set():
            worker.kill()
            return
        used = process_memory(worker.pid)
        if used is not None and used > limit:
            exceeded.set()
            worker.kill()
            return


def main() -> None:
    request = json.loads(sys.stdin.buffer.read())
    limits = Limits(**request["limits"])
    _limit_memory(limits.max_memory_bytes)
    from repoguard.engine.runner import run_inspection

    report = run_inspection(request["path"], request["reference_path"], limits, request.get("remote_sizes"))
    sys.stdout.buffer.write(json.dumps(report.to_dict()).encode())
    sys.stdout.buffer.flush()


def _incomplete(reason: str) -> Report:
    checks = []
    for category in Category:
        check = CheckResult(category)
        check.gap(None, reason)
        checks.append(check)
    gaps = [g for c in checks for g in c.gaps]
    outcome, summary = assess(checks, [], gaps)
    return Report(outcome, summary, [], checks, gaps, 0, DISCLAIMER, coverage=coverage(checks, gaps))


def inspect_folder(path: str | os.PathLike, reference_path: str | os.PathLike | None = None,
                   limits: Limits = Limits(), remote_sizes: dict[str, int] | None = None,
                   cancel: threading.Event | None = None) -> Report:
    """Inspect a local folder in an isolated worker that is stopped at a hard deadline."""
    root = Path(path)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Inspection target must be a real folder.")
    request = json.dumps({
        "path": str(root.resolve()),
        "reference_path": str(Path(reference_path).resolve()) if reference_path is not None else None,
        "limits": asdict(limits),
        "remote_sizes": remote_sizes or {},
    }).encode()
    deadline = max(limits.timeout_seconds, 0) + limits.hard_timeout_grace

    try:
        worker = subprocess.Popen(
            _worker_command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, cwd=PACKAGE_ROOT, env=_worker_env(), shell=False,
            close_fds=True,
        )
    except OSError:
        return _incomplete("The inspection worker could not be started.")
    done, exceeded = threading.Event(), threading.Event()
    monitor = threading.Thread(target=_monitor_memory, daemon=True,
                               args=(worker, limits.max_memory_bytes, done, exceeded, cancel))
    monitor.start()
    try:
        output, _ = worker.communicate(request, timeout=deadline)
    except subprocess.TimeoutExpired:
        worker.kill()
        worker.communicate()
        return _incomplete("The inspection took too long and was stopped.")
    except BaseException:
        worker.kill()
        worker.wait()
        raise
    finally:
        done.set()
        monitor.join()

    if cancel is not None and cancel.is_set():
        return _incomplete("The inspection was cancelled.")
    if exceeded.is_set():
        return _incomplete("The inspection used too much memory and was stopped.")
    if worker.returncode != 0 or len(output) > MAX_OUTPUT_BYTES:
        return _incomplete("The inspection worker stopped unexpectedly.")
    try:
        report = Report.from_dict(json.loads(output))
    except (ValueError, KeyError, TypeError, AttributeError):
        return _incomplete("The inspection worker returned an unreadable result.")
    report.outcome, report.summary = assess(report.checks, report.findings, report.gaps)
    report.coverage = coverage(report.checks, report.gaps)
    if process_memory(os.getpid()) is None:
        report.notes.append("Memory monitoring is unavailable on this system.")
    return report
