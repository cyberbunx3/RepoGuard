"""Shell script inspection. Lines are read as text and never run."""

from __future__ import annotations

import re

from repoguard.engine.code.patterns import is_encoded_blob, raw_public_ip, sensitive_location
from repoguard.engine.model import CheckResult, ProjectFile
from repoguard.report import make_finding, numbered_evidence

DOWNLOAD_RUN = re.compile(
    r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:python3?|perl|node)\b"
    r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b"
)
ELEVATED = re.compile(r"(?:^|[;&|(\s])(?:sudo|doas|pkexec)\s")
WORLD_WRITABLE = re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b")
EVAL = re.compile(r"(?:^|[;&|\s])eval\s")


def logical_lines(text: str):
    """Join backslash-continued lines and drop comments."""
    buffer, start = "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        yield start, buffer + stripped
        buffer = ""
    if buffer:
        yield start, buffer


def command_evidence(lines: list[str], start: int, shift: int = 0):
    """Evidence builder for a backslash-continued command, or None for a single line."""
    first = start - 1
    last = first
    while last + 1 < len(lines) and lines[last].strip().endswith("\\"):
        last += 1
    if last == first:
        return None

    def build(at: int = 0) -> str:
        offset, focus = max(at, 0) + shift, first
        while focus < last and offset >= len(lines[focus].strip()):
            offset -= len(lines[focus].strip())
            focus += 1
        return numbered_evidence(lines, first, last, focus)
    return build


def inspect_command(file: ProjectFile, result: CheckResult, line: int, command: str,
                    snippet: str | None = None, evidence=None) -> None:
    def add(rule: str, detail: str, at: int = 0) -> None:
        shown = evidence(at) if evidence else snippet
        result.findings.append(make_finding(rule, file, line, detail, snippet=shown))

    if match := DOWNLOAD_RUN.search(command):
        add("code.remote_code_execution_chain", "Downloaded content is piped into an interpreter", match.start())
    if match := ELEVATED.search(command):
        add("code.elevated_privileges", "sudo or similar command", match.end() - 1)
    if match := WORLD_WRITABLE.search(command):
        add("code.broad_permissions", "chmod 777 lets anyone change these files", match.start())
    if match := EVAL.search(command):
        add("code.dynamic_execution", "shell eval", match.end() - 1)
    if location := sensitive_location(command):
        add("code.sensitive_file_access", location, command.lower().find(location))
    if ip := raw_public_ip(command):
        add("code.raw_ip_connection", ip, command.find(ip))
    if is_encoded_blob(command):
        add("code.obfuscation", "Long encoded text value")


def inspect_shell(file: ProjectFile, result: CheckResult) -> None:
    lines = file.text.splitlines()
    for number, command in logical_lines(file.text):
        inspect_command(file, result, number, command, evidence=command_evidence(lines, number))
