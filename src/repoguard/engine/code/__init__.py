"""Suspicious code and permissions inspection."""

from __future__ import annotations

import json
import re

from repoguard.engine.code import config
from repoguard.engine.code.javascript import inspect_javascript
from repoguard.engine.code.python_ast import inspect_python, parse
from repoguard.engine.code.shell import inspect_command, inspect_shell
from repoguard.engine.model import CheckResult, Context, GapKind, ProjectFile

PYTHON = {".py", ".pyw"}
JAVASCRIPT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
SHELL = {".sh", ".bash", ".zsh", ".ksh", ".command"}
UNSUPPORTED_CODE = {
    ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".cs", ".swift", ".m", ".scala", ".pl", ".pm", ".lua", ".r", ".jl", ".dart", ".ex", ".exs",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vue", ".svelte", ".groovy", ".clj", ".hs",
    ".zig", ".nim", ".applescript", ".scpt", ".hta", ".wsf",
}


def language(file: ProjectFile) -> str | None:
    if file.suffix in PYTHON:
        return "python"
    if file.suffix in JAVASCRIPT:
        return "javascript"
    if file.suffix in SHELL:
        return "shell"
    if file.text and file.text.startswith("#!"):
        first = file.text.split("\n", 1)[0]
        if "python" in first:
            return "python"
        if "node" in first:
            return "javascript"
        if any(s in first for s in ("sh", "bash", "zsh")):
            return "shell"
        return "other"
    if file.suffix in UNSUPPORTED_CODE:
        return "other"
    return None


def _inspect_notebook(file: ProjectFile, result: CheckResult) -> None:
    cells, commands = [], []
    try:
        for cell in json.loads(file.text).get("cells", []):
            if cell.get("cell_type") != "code":
                continue
            source = cell.get("source", "")
            source = "".join(source) if isinstance(source, list) else source
            kept = []
            for line in source.splitlines():
                stripped = line.lstrip()
                if stripped.startswith("!"):
                    commands.append(stripped[1:])
                kept.append("" if stripped.startswith(("%", "!")) else line)
            cells.append("\n".join(kept))
    except (ValueError, AttributeError, TypeError, RecursionError):
        result.gap(file.path, "This notebook could not be read.")
        return
    source = "\n\n".join(cells)
    tree = parse(source)
    if tree is None:
        result.gap(file.path, "This notebook's code could not be parsed as Python.")
        return
    before = len(result.findings)
    inspect_python(ProjectFile(file.path, file.data, file.size, False, "text", source), result, tree)
    for command in commands:
        inspect_command(file, result, 1, command, snippet=command)
    for finding in result.findings[before:]:
        finding.line = None  # cell line numbers do not match the notebook file


def _is_dockerfile(name: str) -> bool:
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def _is_workflow(file: ProjectFile) -> bool:
    return ".github/workflows/" in f"/{file.path}" and file.suffix in {".yml", ".yaml"}


def _embedded_shell_source(file: ProjectFile) -> str | None:
    name = file.name
    if name == "package.json":
        try:
            scripts = json.loads(file.text).get("scripts")
        except (ValueError, AttributeError, RecursionError):
            return None
        if isinstance(scripts, dict) and any(isinstance(v, str) and v.strip() for v in scripts.values()):
            return "package.json"
    elif _is_dockerfile(name) and re.search(r"(?im)^\s*RUN\s", file.text):
        return "Dockerfiles"
    elif _is_workflow(file) and re.search(r"(?m)^\s*(?:-\s+)?run\s*:", file.text):
        return "workflow files"
    return None


def coverage_notes(files: list[ProjectFile]) -> list[str]:
    texts = [f for f in files if f.text is not None]
    found = {language(f) for f in texts}
    names = [label for key, label in (("javascript", "JavaScript/TypeScript"), ("shell", "shell script"))
             if key in found]
    notes = []
    if names:
        notes.append(f"Detection coverage for {' and '.join(names)} files is less thorough than for Python, "
                     "so issues in those files are more likely to be missed.")
    sources = sorted({s for f in texts if (s := _embedded_shell_source(f))})
    if sources:
        note = (f"Shell commands inside {', '.join(sources)} were checked only for a short list of risky "
                "patterns, so other risky commands may be missed.")
        if "package.json" in sources:
            note += " In package.json, only install-time scripts were checked."
        notes.append(note)
    return notes


def inspect(ctx: Context, result: CheckResult) -> None:
    for file in ctx.files:
        ctx.check_time()
        if file.text is None:
            continue
        lang = language(file)
        name = file.name
        if lang == "python":
            tree = parse(file.text)
            if tree is None:
                result.gap(file.path, "This Python file could not be parsed.")
            else:
                inspect_python(file, result, tree)
        elif lang == "javascript":
            inspect_javascript(file, result)
        elif lang == "shell":
            inspect_shell(file, result)
        elif lang == "other":
            result.gap(file.path, "Code in this programming language is not supported yet.", GapKind.UNSUPPORTED)
        elif file.suffix == ".ipynb":
            _inspect_notebook(file, result)
        elif name == "package.json":
            config.inspect_package_json(file, result)
        elif name == "manifest.json":
            config.inspect_manifest(file, result)
        elif name in {"config.json", "tokenizer_config.json", "preprocessor_config.json"} and (
                "auto_map" in file.text or "trust_remote_code" in file.text):
            config.inspect_model_config(file, result)
        elif _is_dockerfile(name):
            config.inspect_dockerfile(file, result)
        elif _is_workflow(file):
            config.inspect_workflow(file, result)
