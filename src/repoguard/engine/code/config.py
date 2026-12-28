"""Inspection of project configuration files read as data."""

from __future__ import annotations

import json
import re

from repoguard.engine.code.shell import command_evidence, inspect_command, logical_lines
from repoguard.engine.model import CheckResult, GapKind, ProjectFile
from repoguard.report import make_finding

INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
BROAD_EXTENSION_PERMISSIONS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*",
                               "cookies", "webRequest", "nativeMessaging", "debugger", "proxy"}


class YamlUnsupported(ValueError):
    pass


def _scalar(value: str):
    value = value.strip()
    if not value:
        return None
    if value[0] in "&*!":
        raise YamlUnsupported("anchors, aliases and tags are not supported")
    if value[0] in "'\"" and value.endswith(value[0]) and len(value) > 1:
        return value[1:-1]
    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if value.startswith("[") and value.endswith("]"):
        return [_scalar(v) for v in value[1:-1].split(",") if v.strip()]
    if value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for pair in inner.split(","):
            key, sep, val = pair.partition(":")
            if not sep:
                raise YamlUnsupported("unsupported inline mapping")
            out[str(_scalar(key))] = _scalar(val)
        return out
    return {"true": True, "false": False, "null": None, "~": None}.get(value.lower(), value)


def read_yaml(text: str):
    """Read a limited YAML subset into dicts, lists and strings."""
    lines = text.splitlines()
    rows: list[tuple[int, str]] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in {"---", "..."}:
            continue
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise YamlUnsupported("tab indentation")
        indent = len(raw) - len(raw.lstrip(" "))
        block = re.match(r"^(.*?:|-)\s*[|>][-+0-9]*\s*(?:#.*)?$", stripped)
        if block:
            body = []
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() and len(nxt) - len(nxt.lstrip(" ")) <= indent:
                    break
                body.append(nxt.strip())
                i += 1
            rows.append((indent, f"{block.group(1)} \x00" + "\n".join(body)))
            continue
        rows.append((indent, stripped))

    pos = 0

    def value_of(v: str):
        return v[1:] if v.startswith("\x00") else _scalar(v)

    def parse_block(indent: int, depth: int):
        nonlocal pos
        if depth > 40:
            raise YamlUnsupported("nesting too deep")
        if rows[pos][1].startswith("- ") or rows[pos][1] == "-":
            items = []
            while pos < len(rows) and rows[pos][0] == indent and (rows[pos][1] + " ").startswith("- "):
                rest = rows[pos][1][1:].strip()
                if not rest:
                    pos += 1
                    items.append(child(indent, depth))
                elif re.match(r"^[^'\"\[{\x00][^:]*:(\s|$)", rest):
                    rows[pos] = (indent + 2, rest)
                    items.append(parse_block(indent + 2, depth + 1))
                else:
                    pos += 1
                    items.append(value_of(rest))
            return items
        mapping = {}
        while pos < len(rows) and rows[pos][0] == indent and not (rows[pos][1] + " ").startswith("- "):
            match = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?)\s*:(?:\s+(.*))?$", rows[pos][1], re.DOTALL)
            if not match:
                raise YamlUnsupported("unsupported YAML line")
            key = str(_scalar(match.group(1)))
            val = match.group(2)
            pos += 1
            if val is None or val.startswith("#"):
                mapping[key] = child(indent, depth, same_level_list=True)
            else:
                mapping[key] = value_of(val)
        return mapping

    def child(indent: int, depth: int, same_level_list: bool = False):
        if pos < len(rows):
            nxt_indent, nxt = rows[pos]
            if nxt_indent > indent or (same_level_list and nxt_indent == indent and (nxt + " ").startswith("- ")):
                return parse_block(nxt_indent, depth + 1)
        return None

    if not rows:
        return {}
    result = parse_block(rows[0][0], 0)
    if pos != len(rows):
        raise YamlUnsupported("unsupported YAML structure")
    return result


def _find_line(text: str, needle: str) -> int | None:
    for number, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return number
    return None


def _json(file: ProjectFile, result: CheckResult) -> dict | None:
    try:
        data = json.loads(file.text)
    except (ValueError, RecursionError):
        result.gap(file.path, "This configuration file is not valid JSON.")
        return None
    return data if isinstance(data, dict) else None


_JSON_TOKEN = re.compile(r'["{}\[\]]')


def _script_lines(text: str) -> dict[str, int]:
    """Line of each property directly under the top-level "scripts" object of valid JSON."""
    lines: dict[str, int] = {}
    depth, line, counted, pos = 0, 1, 0, 0
    in_scripts = False
    while match := _JSON_TOKEN.search(text, pos):
        start = match.start()
        char = match.group()
        pos = start + 1
        if char in "{[":
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 1:
                in_scripts = False
        else:
            value, pos = json.decoder.scanstring(text, start + 1)
            if depth > 2 or (depth == 2 and not in_scripts):
                continue
            after = pos
            while after < len(text) and text[after] in " \t\r\n":
                after += 1
            if text[after:after + 1] != ":":
                continue
            if depth == 1:
                if value == "scripts":
                    lines = {}  # a repeated key replaces the earlier object
                    after += 1
                    while after < len(text) and text[after] in " \t\r\n":
                        after += 1
                    in_scripts = text[after:after + 1] == "{"
            elif value in INSTALL_HOOKS:
                line += text.count("\n", counted, start)
                counted = start
                lines[value] = line
    return lines


def inspect_package_json(file: ProjectFile, result: CheckResult) -> None:
    data = _json(file, result)
    scripts = data.get("scripts") if data else None
    if not isinstance(scripts, dict):
        return
    try:
        lines = _script_lines(file.text)
    except (ValueError, IndexError):
        lines = {}
    for hook in INSTALL_HOOKS:
        command = scripts.get(hook)
        if isinstance(command, str) and command.strip():
            line = lines.get(hook)
            snippet = None if line else command
            result.findings.append(make_finding("code.install_script", file, line, f"{hook} script",
                                                snippet=snippet))
            inspect_command(file, result, line, command, snippet=snippet)


def inspect_manifest(file: ProjectFile, result: CheckResult) -> None:
    data = _json(file, result)
    if not data or "manifest_version" not in data:
        return
    requested = []
    for key in ("permissions", "host_permissions", "optional_permissions"):
        values = data.get(key)
        if isinstance(values, list):
            requested += [v for v in values if isinstance(v, str) and v in BROAD_EXTENSION_PERMISSIONS]
    if requested:
        result.findings.append(make_finding(
            "code.broad_permissions", file, _find_line(file.text, requested[0]),
            "Browser extension permissions: " + ", ".join(sorted(set(requested)))))


def inspect_model_config(file: ProjectFile, result: CheckResult) -> None:
    data = _json(file, result)
    if not data:
        return
    if data.get("auto_map"):
        result.findings.append(make_finding(
            "code.custom_model_code", file, _find_line(file.text, '"auto_map"'), "auto_map entry"))
    if data.get("trust_remote_code") is True:
        result.findings.append(make_finding(
            "code.custom_model_code", file, _find_line(file.text, '"trust_remote_code"'),
            "trust_remote_code is enabled"))


def inspect_dockerfile(file: ProjectFile, result: CheckResult) -> None:
    lines = file.text.splitlines()
    for number, line in logical_lines(file.text):
        instruction, _, rest = line.partition(" ")
        instruction = instruction.upper()
        evidence = command_evidence(lines, number, len(line) - len(rest))
        if instruction == "RUN":
            inspect_command(file, result, number, rest, evidence=evidence)
        if "--privileged" in rest or (instruction == "ADD" and rest.strip().startswith(("http://", "https://"))):
            shown = evidence(rest.find("--privileged")) if evidence else None
            result.findings.append(make_finding(
                "code.broad_permissions", file, number, "Privileged or remote Docker instruction", snippet=shown))


def inspect_workflow(file: ProjectFile, result: CheckResult) -> None:
    try:
        data = read_yaml(file.text)
    except YamlUnsupported as exc:
        result.gap(file.path, f"This workflow file uses YAML RepoGuard cannot read ({exc}).", GapKind.UNSUPPORTED)
        return
    if not isinstance(data, dict):
        result.gap(file.path, "This workflow file has an unexpected layout.")
        return
    jobs = data.get("jobs") if isinstance(data.get("jobs"), dict) else {}
    scopes = [data, *[j for j in jobs.values() if isinstance(j, dict)]]
    for scope in scopes:
        perms = scope.get("permissions")
        if perms == "write-all":
            result.findings.append(make_finding(
                "code.broad_permissions", file, _find_line(file.text, "write-all"), "permissions: write-all"))
            break
    triggers = data.get("on", data.get("True"))
    names = triggers if isinstance(triggers, (list, dict)) else [triggers]
    if "pull_request_target" in names or "workflow_run" in names:
        result.findings.append(make_finding(
            "code.risky_workflow", file,
            _find_line(file.text, "pull_request_target") or _find_line(file.text, "workflow_run"),
            "Privileged workflow trigger"))
    for job in jobs.values():
        steps = job.get("steps") if isinstance(job, dict) else None
        for step in steps if isinstance(steps, list) else []:
            run = step.get("run") if isinstance(step, dict) else None
            if isinstance(run, str):
                for _, command in logical_lines(run):
                    line = _find_line(file.text, command[:40]) or 1
                    inspect_command(file, result, line, command, snippet=command)
