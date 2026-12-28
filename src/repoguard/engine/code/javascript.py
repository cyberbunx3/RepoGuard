"""JavaScript and TypeScript inspection using a small tokenizer."""

from __future__ import annotations

import re
from dataclasses import dataclass

from repoguard.engine.code.patterns import is_encoded_blob, raw_public_ip, sensitive_location
from repoguard.engine.model import CheckResult, ProjectFile
from repoguard.report import make_finding

_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_NUMBER = re.compile(r"\d[\w.]*")
_REGEX_BEFORE = {"", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}", ";", "return", "=>"}
CHILD_PROCESS = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork"}


@dataclass(frozen=True)
class Token:
    kind: str  # ident, string, number, punct, regex
    value: str
    line: int


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch.isspace():
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
        elif ch in "'\"`":
            start, start_line = i + 1, line
            i += 1
            while i < n and text[i] != ch:
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line += 1
                    if ch != "`":
                        break
                i += 1
            tokens.append(Token("string", text[start:i], start_line))
            i += 1
        elif ch == "/" and (not tokens or tokens[-1].value in _REGEX_BEFORE):
            j, in_class = i + 1, False
            while j < n and text[j] != "\n" and (in_class or text[j] != "/"):
                if text[j] == "\\":
                    j += 1
                elif text[j] == "[":
                    in_class = True
                elif text[j] == "]":
                    in_class = False
                j += 1
            tokens.append(Token("regex", text[i:j + 1], line))
            i = j + 1
        elif m := _IDENT.match(text, i):
            tokens.append(Token("ident", m.group(0), line))
            i = m.end()
        elif m := _NUMBER.match(text, i):
            tokens.append(Token("number", m.group(0), line))
            i = m.end()
        elif text.startswith("=>", i):
            tokens.append(Token("punct", "=>", line))
            i += 2
        else:
            tokens.append(Token("punct", ch, line))
            i += 1
    return tokens


def calls(tokens: list[Token]):
    """Yield (index, receiver, name) for each call expression."""
    for i, tok in enumerate(tokens[:-1]):
        if tok.kind != "ident" or tokens[i + 1].value != "(" or tokens[i + 1].kind != "punct":
            continue
        receiver = None
        if i >= 2 and tokens[i - 1].value == "." and tokens[i - 2].kind == "ident":
            receiver = tokens[i - 2].value
        yield i, receiver, tok.value


def uses_child_process(tokens: list[Token]) -> bool:
    return any(t.kind == "string" and t.value in {"child_process", "node:child_process"} for t in tokens)


def inspect_javascript(file: ProjectFile, result: CheckResult) -> None:
    tokens = tokenize(file.text)

    def add(rule: str, line: int, detail: str) -> None:
        result.findings.append(make_finding(rule, file, line, detail))

    child = uses_child_process(tokens)
    for i, receiver, name in calls(tokens):
        line = tokens[i].line
        if name == "eval" and receiver in {None, "window", "global", "globalThis"}:
            add("code.dynamic_execution", line, "eval()")
        elif name == "Function" and receiver is None:
            add("code.dynamic_execution", line, "Function()")
        elif name in {"runInNewContext", "runInThisContext", "runInContext"}:
            add("code.dynamic_execution", line, f"{name}()")
        elif child and name in CHILD_PROCESS and receiver not in {"re", "regex", "pattern"}:
            if receiver is None or name != "exec" or receiver in {"child_process", "childProcess", "cp"}:
                add("code.shell_command", line, f"{name}()")

    hex_names = 0
    for tok in tokens:
        if tok.kind == "string":
            if location := sensitive_location(tok.value):
                add("code.sensitive_file_access", tok.line, location)
            if ip := raw_public_ip(tok.value):
                add("code.raw_ip_connection", tok.line, ip)
            if is_encoded_blob(tok.value):
                add("code.obfuscation", tok.line, "Long encoded text value")
        elif tok.kind == "ident" and tok.value.startswith("_0x"):
            hex_names += 1
    if hex_names >= 20:
        add("code.obfuscation", 1, "Many machine-generated variable names")
