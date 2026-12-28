"""Exposed-secret inspection. Values are collected for masking and never reported."""

from __future__ import annotations

import math
import re
from collections import Counter

from repoguard.engine.model import CheckResult, Context, ProjectFile
from repoguard.report import MASK, line_number, make_finding

PROVIDER_PATTERNS = {
    "AWS access key ID": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "Hugging Face token": re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "Stripe secret key": re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "OpenAI API key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}"),
    "Anthropic API key": re.compile(r"\bsk-ant-[A-Za-z0-9_-]{40,}"),
    "npm token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "PyPI token": re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}"),
}

PRIVATE_KEY = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*)PRIVATE KEY(?: BLOCK)?-----"
    r"(?P<body>.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.DOTALL,
)

CONNECTION = re.compile(
    r"\b(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|https?|ftp)"
    r"://(?P<user>[^\s:/@'\"]{1,64}):(?P<password>[^\s@/'\"]{3,128})@(?P<host>[^\s/:'\"]+)"
)

ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?P<name>[A-Za-z0-9_.-]{0,40}(?:password|passwd|pwd|secret|api[_-]?key|apikey|"
    r"access[_-]?key|auth[_-]?token|access[_-]?token|token|client[_-]?secret|private[_-]?key))"
    r"['\"]?\s*(?::|=|=>)\s*(?P<quote>['\"]?)(?P<value>[^\s'\"#,;]{8,200})(?P=quote)"
)

PLACEHOLDER = re.compile(
    r"(?i)(example|sample|placeholder|changeme|change_me|your[_-]|dummy|xxxx|\*\*\*|"
    r"<[^>]*>|\$\{|\{\{|%\(|redacted|replace|insert|todo|none|null|undefined|"
    r"os\.environ|getenv|process\.env|env\(|secrets\.|config\.|self\.|args\.|settings\.)"
)

SENSITIVE_NAMES = {".env", ".netrc", ".pgpass", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                   "credentials", "credentials.json", "secrets.json", ".htpasswd"}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}


def entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.search(value)) or len(set(value)) <= 3


def find_provider_tokens(file: ProjectFile, ctx: Context, result: CheckResult) -> set[int]:
    lines: set[int] = set()
    for label, pattern in PROVIDER_PATTERNS.items():
        for match in pattern.finditer(file.text):
            value = match.group(0)
            ctx.secret_values.add(value)
            if _is_placeholder(value):
                continue
            line = line_number(file.text, match.start())
            if line in lines:
                continue
            lines.add(line)
            result.findings.append(make_finding("secrets.provider_token", file, line, label))
    return lines


def find_private_keys(file: ProjectFile, ctx: Context, result: CheckResult) -> set[int]:
    lines: set[int] = set()
    for match in PRIVATE_KEY.finditer(file.text):
        body = match.group("body").replace("\\n", "\n")
        body_lines = [part.strip() for part in body.splitlines() if part.strip()]
        material = "".join(body_lines)
        if len(material) < 40 or not re.fullmatch(r"[A-Za-z0-9+/=:,\- ]+", material):
            continue
        ctx.secret_values.update(body_lines)
        ctx.secret_values.add(match.group("body").strip())
        start = line_number(file.text, match.start())
        end = line_number(file.text, match.end())
        lines.update(range(start, end + 1))
        kind = (match.group("kind").strip() or "generic") + " private key"
        header = match.group(0).split("-----", 2)[1]
        result.findings.append(make_finding(
            "secrets.private_key", file, start, kind,
            snippet=f"-----{header}----- [key contents hidden]",
        ))
    return lines


def find_connection_credentials(file: ProjectFile, ctx: Context, result: CheckResult) -> set[int]:
    lines: set[int] = set()
    for match in CONNECTION.finditer(file.text):
        password = match.group("password")
        if len(password) >= 6:
            ctx.secret_values.add(password)
        if _is_placeholder(password) or password.lower() in {"password", "pass", "secret"}:
            continue
        line = line_number(file.text, match.start())
        lines.add(line)
        shown = match.group(0).replace(f":{password}@", f":{MASK}@")
        result.findings.append(make_finding(
            "secrets.connection_credentials", file, line, f"{match.group('scheme')} connection",
            snippet=shown))
    return lines


def find_assignments(file: ProjectFile, ctx: Context, result: CheckResult, seen: set[int]) -> None:
    for match in ASSIGNMENT.finditer(file.text):
        value = match.group("value")
        quoted = bool(match.group("quote"))
        if not quoted and file.suffix in {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"}:
            continue  # unquoted values in code are usually variables
        if _is_placeholder(value) or value.startswith(("$", "/", "http://", "https://")):
            continue
        if re.fullmatch(r"[A-Za-z_]+(?:\.[A-Za-z_]+)+", value) or "(" in value:
            continue
        has_mix = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")) >= 2
        if not has_mix or entropy(value) < 3.0:
            continue
        ctx.secret_values.add(value)
        line = line_number(file.text, match.start())
        if line in seen:
            continue
        seen.add(line)
        result.findings.append(make_finding(
            "secrets.hardcoded_credential", file, line, f"Value assigned to {match.group('name')}"))


def find_sensitive_files(file: ProjectFile, result: CheckResult) -> None:
    name = file.name
    if name in SENSITIVE_NAMES or file.suffix in SENSITIVE_SUFFIXES or (
        name.startswith(".env.") and not name.endswith((".example", ".sample", ".template"))
    ):
        if file.size:
            result.findings.append(make_finding("secrets.sensitive_file", file, None, file.name))


def inspect(ctx: Context, result: CheckResult) -> None:
    for file in ctx.files:
        ctx.check_time()
        find_sensitive_files(file, result)
        if file.text is None:
            continue
        seen = find_private_keys(file, ctx, result)
        seen |= find_provider_tokens(file, ctx, result)
        seen |= find_connection_credentials(file, ctx, result)
        find_assignments(file, ctx, result, seen)
