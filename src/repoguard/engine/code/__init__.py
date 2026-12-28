"""Suspicious code and permissions inspection."""

from __future__ import annotations

import json
import re

from repoguard.engine.code import config
from repoguard.engine.code.javascript import inspect_javascript
from repoguard.engine.code.python_ast import inspect_python, parse
from repoguard.engine.code.shell import inspect_command, inspect_shell, logical_lines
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


_MAGIC = re.compile(r"(%%?)([A-Za-z_][\w.]*|!)(.*)", re.DOTALL)
_ASSIGNED = re.compile(r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*=\s*(!.*|%(?:system|sx)\b.*)", re.DOTALL)
_SHELL_MAGICS = {"system", "sx"}
_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_OPTION_WORD = re.compile(r"[\w./:+-]+")
# Python-running magics: flags without values, and options with the values they accept.
_PYTHON_MAGICS = {
    "time": ({"--no-raise-error"}, {}),
    "timeit": ({"-t", "-c", "-q", "-o"}, {o: _NUMBER for o in ("-n", "-r", "-p", "-v")}),
    "prun": ({"-r", "-q"}, {o: _OPTION_WORD for o in ("-D", "-l", "-s", "-T")}),
    "debug": (set(), {"--breakpoint": _OPTION_WORD, "-b": _OPTION_WORD}),
}
_BENIGN_MAGICS = {"matplotlib", "config", "cd", "pwd", "ls", "env", "set_env", "who", "whos", "who_ls",
                  "lsmagic", "colors", "xmode", "pprint", "precision", "reset", "reset_selective",
                  "pinfo", "pinfo2", "quickref", "magic"}
_SHELL_CELLS = {"bash", "sh", "!"}
_PYTHON_CELLS = {"time", "timeit", "capture", "prun", "debug", "python", "python3"}
_JS_CELLS = {"javascript", "js"}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}


def _string_state(line: str, quote: str | None) -> str | None:
    """Track whether a Python line ends inside a multiline string."""
    i, n = 0, len(line)
    while i < n:
        if quote:
            if line[i] == "\\":
                i += 2
                continue
            if line.startswith(quote, i):
                i += len(quote)
                quote = None
                continue
            i += 1
            continue
        char = line[i]
        if char == "#":
            break
        if char in "'\"":
            quote = char * 3 if line.startswith(char * 3, i) else char
            i += len(quote)
            continue
        i += 1
    if quote and len(quote) == 1 and not line.endswith("\\"):
        return None
    return quote


def _split_word(text: str) -> tuple[str, str]:
    parts = text.split(None, 1)
    return (parts[0], parts[1] if len(parts) > 1 else "") if parts else ("", "")


def _magic_argument(name: str, argument: str) -> str | None:
    """Drop a Python-running magic's known options, or return None if an option is malformed.

    Any other leading token stays in the returned Python source.
    """
    flags, valued = _PYTHON_MAGICS[name]
    rest = argument.strip()
    while rest.startswith("-"):
        word, after = _split_word(rest)
        if word in flags:
            rest = after
            continue
        option, value = word, ""
        if word in valued:
            value, after = _split_word(after)
        elif word.startswith("--") and "=" in word:
            option, value = word.split("=", 1)
        elif not word.startswith("--") and word[:2] in valued:
            option, value = word[:2], word[2:]
        if option not in valued:
            break
        if not valued[option].fullmatch(value):
            return None
        rest = after
    return rest


class _Notebook:
    def __init__(self, file: ProjectFile, result: CheckResult):
        self.file, self.result = file, result
        self.python: list[str] = []
        self.owners: list[int] = []
        self.blocks: list[tuple[int, str, str]] = []  # cell, language, source
        self.skipped: dict[str, int] = {}

    def _skip(self, cell: int, name: str) -> None:
        self.skipped.setdefault(name[:40], cell)

    def _add_python(self, cell: int, lines: list[str]) -> None:
        self.python += [*lines, ""]
        self.owners += [cell] * (len(lines) + 1)

    def cell(self, number: int, source: str) -> None:
        lines = source.splitlines()
        first = lines[0].strip() if lines else ""
        if first.startswith("%%"):
            match = _MAGIC.fullmatch(first)
            name, argument = (match[2], match[3].strip()) if match else ("", "")
            body = lines[1:]
            if name in _SHELL_CELLS:
                self.blocks.append((number, "shell", "\n".join(body)))
                return
            if name in _JS_CELLS:
                self.blocks.append((number, "javascript", "\n".join(body)))
                return
            if name == "script":
                self._script(number, argument, body)
                return
            if name == "writefile":
                self._writefile(number, argument, body)
                return
            if name not in _PYTHON_CELLS:
                self._skip(number, f"%%{name}")
                return
            lines = ["", *body]
        self._add_python(number, self._lines(number, lines))

    def _script(self, cell: int, argument: str, body: list[str]) -> None:
        words = argument.split()
        program = ""
        while words:
            word = words.pop(0)
            if word in {"--out", "--err", "--proc", "-o", "-e"}:
                words = words[1:]
            elif not word.startswith("-"):
                program = word.rsplit("/", 1)[-1]
                break
        if program in _SHELLS:
            self.blocks.append((cell, "shell", "\n".join(body)))
        elif program in {"python", "python3"}:
            self._add_python(cell, body)
        elif program == "node":
            self.blocks.append((cell, "javascript", "\n".join(body)))
        else:
            self._skip(cell, "%%script")

    def _writefile(self, cell: int, argument: str, body: list[str]) -> None:
        words = [w for w in argument.split() if w not in {"-a", "--append"}]
        target = words[0] if len(words) == 1 else ""
        text = "\n".join(body)
        lang = language(ProjectFile(target, b"", 0, False, "text", text)) if target else None
        if lang == "python":
            self._add_python(cell, body)
        elif lang in {"shell", "javascript"}:
            self.blocks.append((cell, lang, text))
        else:
            self._skip(cell, "%%writefile")

    def _lines(self, cell: int, lines: list[str]) -> list[str]:
        kept: list[str] = []
        quote = None
        i = 0
        while i < len(lines):
            line = lines[i]
            i += 1
            stripped = line.strip()
            if quote or not (stripped.startswith(("%", "!")) or _ASSIGNED.fullmatch(stripped)):
                quote = _string_state(line, quote)
                kept.append(line)
                continue
            indent = line[:len(line) - len(line.lstrip())]
            assigned = _ASSIGNED.fullmatch(stripped)
            command = assigned[2] if assigned else stripped
            placeholder = f"{indent}{assigned[1]} = None" if assigned else f"{indent}pass"
            magic = _MAGIC.fullmatch(command)
            if command.startswith("!") or (magic and magic[1] == "%" and magic[2] in _SHELL_MAGICS):
                shell = command.lstrip("!") if command.startswith("!") else magic[3]
                kept.append(placeholder)
                while shell.rstrip().endswith("\\") and i < len(lines):
                    shell = shell.rstrip()[:-1] + " " + lines[i].strip()
                    i += 1
                    kept.append("")
                self.blocks.append((cell, "command", shell.strip()))
            elif not magic:
                quote = _string_state(line, quote)
                kept.append(line)
            elif magic[1] == "%%":
                self._skip(cell, f"%%{magic[2]}")
                kept.append(placeholder)
            elif magic[2] in _PYTHON_MAGICS:
                argument = _magic_argument(magic[2], magic[3])
                if argument and parse(argument) is not None:
                    kept.append(indent + argument)
                else:
                    if argument is None or argument:
                        self._skip(cell, f"%{magic[2]}")
                    kept.append(placeholder)
            else:
                if magic[2] not in _BENIGN_MAGICS:
                    self._skip(cell, f"%{magic[2]}")
                kept.append(placeholder)
        return kept

    def _part(self, text: str) -> ProjectFile:
        return ProjectFile(self.file.path, self.file.data, self.file.size, False, "text", text)

    def _tag(self, start: int, cell=None) -> None:
        for finding in self.result.findings[start:]:
            owner = cell
            if owner is None and finding.line and finding.line <= len(self.owners):
                owner = self.owners[finding.line - 1]
            if owner is not None:
                finding.detail = f"{finding.detail} (notebook cell {owner})"
            finding.line = None  # cell line numbers do not match the notebook file

    def inspect(self) -> None:
        source = "\n".join(self.python)
        tree = parse(source)
        if tree is None:
            self.result.gap(self.file.path, "This notebook's code could not be parsed as Python.")
        else:
            start = len(self.result.findings)
            inspect_python(self._part(source), self.result, tree)
            self._tag(start)
        for cell, lang, text in self.blocks:
            start = len(self.result.findings)
            if lang == "command":
                inspect_command(self.file, self.result, 1, text, snippet=text)
            elif lang == "shell":
                part = self._part(text)
                for number, command in logical_lines(text):
                    inspect_command(part, self.result, number, command, snippet=command)
            else:
                inspect_javascript(self._part(text), self.result)
            self._tag(start, cell)
        if self.skipped:
            names = [f"{name} in cell {cell}" for name, cell in list(self.skipped.items())[:5]]
            more = f" and {len(self.skipped) - 5} more" if len(self.skipped) > 5 else ""
            self.result.gap(self.file.path, "These notebook magic commands were not inspected: "
                                            f"{', '.join(names)}{more}.", GapKind.UNSUPPORTED)


def _inspect_notebook(file: ProjectFile, result: CheckResult) -> None:
    notebook = _Notebook(file, result)
    try:
        cells = json.loads(file.text).get("cells")
        if not isinstance(cells, list):
            raise TypeError("missing cells")
        for number, cell in enumerate(cells, 1):
            if cell.get("cell_type") != "code":
                continue
            source = cell.get("source", "")
            source = "".join(source) if isinstance(source, list) else source
            notebook.cell(number, source)
    except (ValueError, AttributeError, TypeError, RecursionError):
        result.gap(file.path, "This notebook could not be read.")
        return
    notebook.inspect()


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
