"""Reads declared dependencies from project files as plain data."""

from __future__ import annotations

import configparser
import json
import re
import shlex
import tomllib
from dataclasses import dataclass, field, replace

from repoguard.engine.model import ProjectFile

SUPPORTED = {"requirements.txt", "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock",
             "package.json", "package-lock.json", "cargo.lock"}
UNSUPPORTED = {"go.mod", "go.sum", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile.lock",
               "composer.lock", "yarn.lock", "pnpm-lock.yaml", "uv.lock", "setup.py", "setup.cfg",
               "environment.yml", "environment.yaml", "cargo.toml", "gemfile",
               "composer.json", "bun.lock", "bun.lockb", "pdm.lock", "npm-shrinkwrap.json",
               "packages.config", "packages.lock.json", "paket.lock", "paket.dependencies",
               "directory.packages.props", "package.swift", "package.resolved", "podfile",
               "podfile.lock", "cartfile", "cartfile.resolved", "mix.exs", "mix.lock", "rebar.lock",
               "pubspec.yaml", "pubspec.lock", "deno.json", "deno.jsonc", "deno.lock",
               "conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json", "build.sbt",
               "project.clj", "deps.edn", "stack.yaml", "stack.yaml.lock", "cabal.project",
               "renv.lock", "conda-lock.yml", "pixi.toml",
               "pixi.lock", "conda.yaml", "conda.yml", "cpanfile", "cpanfile.snapshot",
               "shard.yml", "shard.lock", "build.zig.zon", "bower.json", "libs.versions.toml",
               "settings.gradle", "settings.gradle.kts", "gradle.lockfile", "ivy.xml",
               "flake.lock", "chart.yaml", "chart.lock", "go.work", "requirements.in",
               "constraints.txt", "pylock.toml", "jsr.json", "gleam.toml", "dune-project"}
UNSUPPORTED_SUFFIXES = (".csproj", ".fsproj", ".vbproj", ".gemspec", ".cabal", ".nuspec", ".rockspec",
                        ".podspec", ".opam", ".nimble")

SOURCE = "source"
DECLARATION = "declaration"

_PY_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PEP508 = re.compile(rf"\s*(?P<name>{_PY_NAME})\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)", re.DOTALL)
_EXACT = re.compile(r"^={2,3}\s*([^\s,*]+)\s*$")
_REQUIREMENTS = re.compile(r"(?:.*[-_.])?requirements?(?:[-_.].*)?\.txt")
_REQUIREMENTS_DIRS = {"requirements", "requirement", "reqs"}
_ARCHIVE = re.compile(r"\.(?:whl|zip|tar|tar\.gz|tgz|tar\.bz2|tbz|tar\.xz|txz|egg)$", re.IGNORECASE)
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
_VCS = ("git", "hg", "svn", "bzr")


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str | None  # None when the version is not pinned
    file: str
    line: int | None = None
    constraint: str | None = None  # declared requirement when the version is not pinned
    syntax: str | None = None  # constraint dialect when it differs from the ecosystem default
    unsupported: str | None = None  # why this dependency cannot be checked
    problem: str = SOURCE  # SOURCE or DECLARATION when unsupported
    local: str | None = None  # repository folder of a local project this dependency points to
    workspace: bool = False  # refers to a workspace member by name
    unverified: str | None = None  # checked, but its source or version could not be confirmed
    installed: str | None = None  # name an npm alias is installed under
    named: bool = False  # a local dependency that declares the project's name
    override: bool = False  # an npm override or resolution
    selector: str | None = None  # version range an override selector is limited to
    parents: tuple[str, ...] = ()  # packages an override is scoped under
    kind: str | None = None  # dependency group a pnpm override is limited to


@dataclass
class Declarations:
    deps: list[Dependency] = field(default_factory=list)
    includes: list[tuple[str, int]] = field(default_factory=list)
    data: dict = field(default_factory=dict)
    constraints: list[tuple[str, int]] = field(default_factory=list)
    bare: list[tuple[str, int]] = field(default_factory=list)  # bare names that may be folders


def normalize(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def folder_of(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def join(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def resolve_path(base: str, target: str) -> str | None:
    """Resolve a relative path lexically inside the repository, or None if it leaves it."""
    if not target or len(target) > 1024 or target.startswith(("/", "~")) or _SCHEME.match(target):
        return None
    if any(ch in target for ch in "\\$%\x00{}*?") or any(ord(ch) < 32 for ch in target):
        return None
    parts = base.split("/") if base else []
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def is_requirements_file(file: ProjectFile) -> bool:
    name = file.name
    if not name.endswith(".txt"):
        return False
    if _REQUIREMENTS.fullmatch(name):
        return True
    return folder_of(file.path).rsplit("/", 1)[-1].lower() in _REQUIREMENTS_DIRS


def is_unsupported_dependency_file(file: ProjectFile) -> bool:
    name = file.name
    return name in UNSUPPORTED or name.endswith(UNSUPPORTED_SUFFIXES) or (
        name.startswith("pylock.") and name.endswith(".toml")) or (
        "requirements" in name and name.endswith(".in"))


CONFIG_FILES = {".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", "uv.toml", "pdm.toml", "poetry.toml",
                "pnpm-workspace.yaml", "bunfig.toml"}


def is_config_file(file: ProjectFile) -> bool:
    if file.name in CONFIG_FILES:
        return True
    return file.name in ("config", "config.toml") and folder_of(file.path).rsplit("/", 1)[-1].lower() == ".cargo"


def is_dependency_file(file: ProjectFile) -> bool:
    return file.name in SUPPORTED or is_unsupported_dependency_file(file) or is_requirements_file(file) \
        or is_config_file(file)


def _source(ecosystem: str, name: str, file: str, reason: str, line: int | None = None, **extra) -> Dependency:
    return Dependency(ecosystem, name, None, file, line, unsupported=reason, **extra)


def _unreadable(ecosystem: str, name: str, file: str, reason: str, line: int | None = None) -> Dependency:
    return Dependency(ecosystem, name, None, file, line, unsupported=reason, problem=DECLARATION)


def _label(text: str) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= 80 else text[:77] + "..."


def _table(value, what: str = "dependency table") -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"bad {what}")
    return value


def _items(value, what: str = "dependency list") -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"bad {what}")
    return value


# Python requirements ---------------------------------------------------------

def _python_location(target: str, file: str, line: int | None, name: str | None = None,
                     editable: bool = False) -> Dependency:
    target = target.strip()
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
    shown = normalize("PyPI", name or egg[1]) if name or egg else _label(target)
    scheme = _SCHEME.match(target)
    if scheme:
        kind = scheme[1].lower()
        if kind.split("+")[0] in _VCS:
            return _source("PyPI", shown, file, "comes from a Git or other version-control repository", line)
        return _source("PyPI", shown, file, "comes from a direct URL", line)
    path = re.sub(r"\[[^\]]*\]$", "", target)
    local = None if _ARCHIVE.search(path) else resolve_path(folder_of(file), path)
    reason = "is an editable install" if editable else "comes from a local path"
    return _source("PyPI", shown, file, reason, line, local=local, named=bool(name or egg))


def _is_location(text: str) -> bool:
    return bool(_SCHEME.match(text)) or text.startswith((".", "/", "~")) or "/" in text or "\\" in text \
        or bool(_ARCHIVE.search(text))


def _python_requirement(spec: str, file: str, line: int | None = None) -> Dependency:
    body = spec.split(";", 1)[0].strip()
    head = body.split("@", 1)[0]
    if _is_location(head.strip()):
        return _python_location(body, file, line)
    match = _PEP508.fullmatch(body)
    if not match:
        return _unreadable("PyPI", _label(spec), file, "could not be read as a dependency", line)
    name = normalize("PyPI", match["name"])
    requirement = match["spec"].strip()
    if requirement.startswith("@"):
        return _python_location(requirement[1:], file, line, name)
    if requirement and requirement[0] not in "(<>=!~^":
        return _unreadable("PyPI", _label(spec), file, "could not be read as a dependency", line)
    exact = _EXACT.match(requirement)
    return Dependency("PyPI", name, exact.group(1) if exact else None, file, line,
                      None if exact else requirement or None)


_PYPI_INDEX = re.compile(r"https://pypi\.(?:org|python\.org)/simple/?")
_FLAG_OPTIONS = {"--require-hashes", "--pre", "--prefer-binary", "--no-require-hashes", "--no-index"}
_VALUE_OPTIONS = {"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "-i", "--index-url",
                  "--pypi-url", "--extra-index-url", "-f", "--find-links", "--only-binary", "--no-binary",
                  "--use-feature", "--all-releases", "--only-final"}
_PER_REQUIREMENT = {"--hash", "--config-settings", "-C"}
_COMMENT = re.compile(r"(^|\s+)#.*$")


def _logical_lines(text: str):
    """Join continued lines and drop comments the way pip does."""
    pending: list[str] = []
    start = 0
    joined = []
    for number, raw in enumerate(text.splitlines(), 1):
        if not raw.endswith("\\") or _COMMENT.match(raw):
            if _COMMENT.match(raw):
                raw = " " + raw
            if pending:
                joined.append((start, "".join([*pending, raw])))
                pending = []
            else:
                joined.append((number, raw))
        else:
            if not pending:
                start = number
            pending.append(raw.strip("\\"))
    if pending:
        joined.append((start, "".join(pending)))
    for number, raw in joined:
        line = _COMMENT.sub("", raw).strip()
        if line:
            yield number, line


def _split_options(line: str) -> tuple[str, str]:
    """Split a requirements line into its requirement and its options, as pip does."""
    tokens = line.split(" ")
    cut = next((i for i, t in enumerate(tokens) if t.startswith("-")), len(tokens))
    return " ".join(tokens[:cut]), " ".join(tokens[cut:])


def _options(tokens: list[str], values: set[str], flags: set[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """Parse the options in a token list, returning the supported ones and the unsupported tokens."""
    out, bad, i = [], [], 0
    while i < len(tokens):
        token = tokens[i]
        i += 1
        if not token.startswith("-") or token in ("-", "--"):
            bad.append(token)
            continue
        if token.startswith("--"):
            name, sep, value = token.partition("=")
        else:
            name, value = token[:2], token[2:]
            sep = "=" if value else ""
        if name in flags:
            if sep:
                bad.append(token)
            else:
                out.append((name, ""))
            continue
        if name not in values:
            bad.append(token)
            if not sep and i < len(tokens) and not tokens[i].startswith("-"):
                i += 1  # the value of an unsupported option
            continue
        if not sep:
            if i >= len(tokens) or tokens[i].startswith("-"):
                bad.append(token)
                continue
            value = tokens[i]
            i += 1
        if not value:
            bad.append(token)
            continue
        out.append((name, value))
    return out, bad


def _requirements(file: ProjectFile) -> Declarations:
    out = Declarations()

    def unsupported(token: str, number: int) -> None:
        out.deps.append(_unreadable("PyPI", _label(token), file.path,
                                    "is a requirements option RepoGuard does not support", number))

    for number, line in _logical_lines(file.text):
        args, rest = _split_options(line)
        hidden = next((t for t in args.split(";", 1)[0].split() if t.lstrip("'\"\\").startswith("-")), None)
        if hidden is not None:
            unsupported(hidden, number)
            args = args[:args.index(hidden)].strip()
            if not args:
                rest = line
        try:
            tokens = shlex.split(rest)
        except ValueError:
            unsupported(rest, number)
            tokens = rest.split()
        if args:
            _, bad = _options(tokens, _PER_REQUIREMENT, set())
            for token in bad:
                unsupported(token, number)
            dep = _python_requirement(args, file.path, number)
            out.deps.append(dep)
            body = args.split(";", 1)[0].strip()
            if not dep.unsupported and re.fullmatch(_PY_NAME, body):
                out.bare.append((body, number))
            if not bad:
                continue
            options, _ = _options(tokens, _VALUE_OPTIONS | _PER_REQUIREMENT, _FLAG_OPTIONS)
        else:
            options, bad = _options(tokens, _VALUE_OPTIONS, _FLAG_OPTIONS)
            for token in bad:
                unsupported(token, number)
        for option, value in options:
            if option in ("-r", "--requirement"):
                out.includes.append((value, number))
            elif option in ("-e", "--editable"):
                out.deps.append(_python_location(value.split(";", 1)[0], file.path, number, editable=True))
            elif option in ("-c", "--constraint"):
                out.constraints.append((value, number))
            elif option in ("-i", "--index-url", "--pypi-url", "--extra-index-url"):
                if not _PYPI_INDEX.fullmatch(value):
                    out.deps.append(_source("PyPI", "This file", file.path,
                                            "installs from a package index other than PyPI", number))
            elif option in ("-f", "--find-links", "--no-index"):
                out.deps.append(_source("PyPI", "This file", file.path,
                                        "installs from a source other than PyPI", number))
    return out


# pyproject.toml --------------------------------------------------------------

_NON_REGISTRY = ("git", "path", "url", "file")


def _poetry_dependency(name: str, spec, file: str) -> list[Dependency]:
    name = normalize("PyPI", name)
    if isinstance(spec, list):
        if not spec:
            raise ValueError("empty dependency list")
        return [d for item in spec for d in _poetry_dependency(name, item, file)]
    if isinstance(spec, dict):
        if "path" in spec and not any(k in spec for k in ("git", "url", "file", "source")):
            path = spec["path"]
            local = resolve_path(folder_of(file), path) if isinstance(path, str) and not _ARCHIVE.search(path) else None
            return [_source("PyPI", name, file, "comes from a local path", local=local, named=True)]
        if any(k in spec for k in _NON_REGISTRY) or "source" in spec:
            return [_source("PyPI", name, file, "comes from a git, path, URL or other non-default source")]
        spec = spec.get("version")
        if spec is None:
            return [Dependency("PyPI", name, None, file)]
    if not isinstance(spec, str):
        return [_unreadable("PyPI", name, file, "has an unreadable version")]
    text = spec.strip()
    version = text if re.fullmatch(r"\d+(\.\d+)*", text) else None
    return [Dependency("PyPI", name, version, file, None, None if version else text, "poetry")]


def _pep508_list(specs, file: str) -> list[Dependency]:
    deps = []
    for spec in _items(specs):
        if not isinstance(spec, str):
            raise ValueError("unexpected dependency entry")
        deps.append(_python_requirement(spec, file))
    return deps


_DYNAMIC_FIELDS = ("dependencies", "optional-dependencies")


def _dynamic(project: dict, tool: dict, file: str) -> list[Dependency]:
    declared = _items(project.get("dynamic"), "dynamic list")
    found = [f for f in _DYNAMIC_FIELDS if f in declared]
    setuptools = _table(_table(tool.get("setuptools")).get("dynamic"))
    found += [f for f in _DYNAMIC_FIELDS if f in setuptools and f not in found]
    out = [_unreadable("PyPI", f"The {f} list", file, "is generated dynamically and could not be established")
           for f in found]
    hatch = _table(tool.get("hatch"))
    if _table(hatch.get("metadata")).get("hooks") and not found:
        out.append(_unreadable("PyPI", "The dependency list", file,
                               "may be changed by a build hook and could not be established"))
    return out


def uv_sources(data: dict) -> dict:
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    return {normalize("PyPI", k): v for k, v in _table(uv.get("sources")).items()}


def apply_uv_sources(deps: list[Dependency], sources: dict, origin: str) -> list[Dependency]:
    """Redirect dependencies named in a tool.uv.sources table declared in `origin`."""
    if not sources:
        return deps
    out = []
    for dep in deps:
        spec = sources.get(dep.name)
        if spec is None or dep.unsupported:
            out.append(dep)
        elif isinstance(spec, dict) and spec.get("workspace") is True:
            out.append(_source("PyPI", dep.name, dep.file, "comes from a workspace member", workspace=True))
        elif isinstance(spec, dict) and set(spec) <= {"path", "editable", "marker"} and isinstance(spec.get("path"), str):
            path = spec["path"]
            local = None if _ARCHIVE.search(path) else resolve_path(folder_of(origin), path)
            out.append(_source("PyPI", dep.name, dep.file, "comes from a local path", local=local, named=True))
        else:
            out.append(_source("PyPI", dep.name, dep.file, "comes from a git, URL or other non-default source"))
    return out


def _index_gap(ecosystem: str, file: str) -> Dependency:
    registry = {"PyPI": "PyPI", "npm": "the npm registry", "crates.io": "crates.io"}[ecosystem]
    return _source(ecosystem, "This file", file, f"installs from a package index other than {registry}")


def _is_pypi(url) -> bool:
    return isinstance(url, str) and bool(_PYPI_INDEX.fullmatch(url.strip()))


def _uv_indexes(uv: dict) -> bool:
    """Whether uv settings redirect package installation away from PyPI."""
    for table in (uv, _table(uv.get("pip"))):
        if table.get("no-index") or table.get("find-links") or table.get("proxy-index") \
                or table.get("torch-backend"):
            return True
        for key in ("index-url", "default-index"):
            if key in table and not _is_pypi(table[key]):
                return True
        for key in ("extra-index-url", "index"):
            value = table.get(key)
            for item in [value] if isinstance(value, str) else _items(value):
                if not _is_pypi(item.get("url") if isinstance(item, dict) else item):
                    return True
    return False


def _manifest_indexes(tool: dict, file: str) -> list[Dependency]:
    uv = _table(tool.get("uv"))
    custom = _uv_indexes(uv)
    for source in _items(_table(tool.get("pdm")).get("source")):
        custom |= not _is_pypi(_table(source).get("url"))
    for source in _items(_table(tool.get("poetry")).get("source")):
        custom |= not _is_pypi(_table(source).get("url"))
    out = [_index_gap("PyPI", file)] if custom else []
    out += _uv_changes(uv, "tool.uv.", file, ("override-dependencies", "constraint-dependencies",
                                              "dependency-metadata"))
    overrides = _table(_table(_table(tool.get("pdm")).get("resolution")).get("overrides"))
    for name, spec in overrides.items():
        if not isinstance(spec, str) or not re.fullmatch(_PY_NAME, name):
            out.append(_unreadable("PyPI", _label(name), file, "is a PDM override RepoGuard cannot read"))
            continue
        spec = spec.strip()
        if _is_location(spec):
            out.append(_python_location(spec, file, None, name))
        elif re.fullmatch(r"\d+(\.\d+)*", spec):
            out.append(Dependency("PyPI", normalize("PyPI", name), spec, file))
        else:
            out.append(_python_requirement(f"{name}{spec}", file))
    return out


def _uv_changes(uv: dict, prefix: str, file: str, keys: tuple[str, ...]) -> list[Dependency]:
    out = []
    for where, table in ((prefix, uv), (f"{prefix}pip.", _table(uv.get("pip")))):
        for key in keys:
            if table.get(key):
                out.append(_unreadable("PyPI", f"{where}{key}", file, "changes dependencies in a way RepoGuard "
                                                                      "does not support"))
    return out


def _pyproject(file: ProjectFile) -> Declarations:
    data = tomllib.loads(file.text)
    project = _table(data.get("project"))
    tool = _table(data.get("tool"))
    deps = _pep508_list(project.get("dependencies"), file.path)
    for specs in _table(project.get("optional-dependencies")).values():
        deps += _pep508_list(specs, file.path)
    groups = _table(data.get("dependency-groups"))
    known = {normalize("PyPI", g) for g in groups}
    for specs in groups.values():
        specs = _items(specs)
        for spec in specs:
            if isinstance(spec, dict) and "include-group" in spec:
                target = spec["include-group"]
                if not isinstance(target, str) or normalize("PyPI", target) not in known:
                    deps.append(_unreadable("PyPI", _label(target), file.path,
                                            "is a dependency group that is not declared"))
        deps += _pep508_list([s for s in specs if not (isinstance(s, dict) and "include-group" in s)], file.path)
    uv = _table(tool.get("uv"))
    deps += _pep508_list(uv.get("dev-dependencies"), file.path)
    for specs in _table(_table(tool.get("pdm")).get("dev-dependencies")).values():
        deps += _pep508_list([s for s in _items(specs) if not (isinstance(s, dict) and "include-group" in s)],
                             file.path)
    deps = apply_uv_sources(deps, uv_sources(data), file.path)
    poetry = _table(tool.get("poetry"))
    tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    tables += [_table(group).get("dependencies") for group in _table(poetry.get("group")).values()]
    declared = {d.name for d in deps}
    for table in tables:
        for name, spec in _table(table).items():
            if isinstance(spec, dict) and "version" not in spec and normalize("PyPI", name) in declared \
                    and not any(k in spec for k in (*_NON_REGISTRY, "source")):
                continue  # Poetry 2 metadata supplementing a project dependency
            if name.lower() != "python":
                deps += _poetry_dependency(name, spec, file.path)
    deps += _manifest_indexes(tool, file.path)
    deps += _dynamic(project, tool, file.path)
    return Declarations(list(dict.fromkeys(deps)), data=data)


# Pipfile ---------------------------------------------------------------------

def _pipfile_spec(name: str, spec, file: str) -> Dependency:
    name = normalize("PyPI", name)
    if isinstance(spec, dict):
        if "path" in spec and not any(k in spec for k in (*_VCS, "file", "ref")):
            path = spec["path"]
            local = resolve_path(folder_of(file), path) if isinstance(path, str) and not _ARCHIVE.search(path) else None
            return _source("PyPI", name, file, "comes from a local path", local=local, named=True)
        if any(k in spec for k in (*_VCS, "file", "ref", "editable")):
            return _source("PyPI", name, file, "comes from a Git, file or other non-registry source")
        spec = spec.get("version")
    if spec is None or spec == "*":
        return Dependency("PyPI", name, None, file)
    if not isinstance(spec, str):
        return _unreadable("PyPI", name, file, "has an unreadable version")
    exact = _EXACT.match(spec.strip())
    return Dependency("PyPI", name, exact.group(1) if exact else None, file, None,
                      None if exact else spec.strip() or None)


def _custom_indexes(sources, file: str) -> list[Dependency]:
    for source in _items(sources):
        url = _table(source).get("url")
        if not isinstance(url, str) or not _PYPI_INDEX.fullmatch(url):
            return [_source("PyPI", "This file", file, "installs from a package index other than PyPI")]
    return []


def _pipfile(file: ProjectFile) -> Declarations:
    data = tomllib.loads(file.text)
    deps = _custom_indexes(data.get("source"), file.path)
    for key, table in data.items():
        if key in ("source", "requires", "scripts", "pipenv"):
            continue
        deps += [_pipfile_spec(name, spec, file.path) for name, spec in _table(table).items()]
    return Declarations(deps, data=data)


def _pipfile_lock(file: ProjectFile) -> Declarations:
    data = _table(json.loads(file.text))
    sections = [k for k in data if k != "_meta"]
    if not sections:
        raise ValueError("empty lockfile")
    deps = _custom_indexes(_table(data.get("_meta")).get("sources"), file.path)
    for section in sections:
        for name, info in _table(data[section]).items():
            info = _table(info)
            if any(k in info for k in (*_VCS, "path", "file", "ref", "editable")):
                deps.append(_pipfile_spec(name, info, file.path))
                continue
            spec = info.get("version")
            if spec is not None and not isinstance(spec, str):
                deps.append(_unreadable("PyPI", normalize("PyPI", name), file.path, "has an unreadable version"))
                continue
            exact = _EXACT.match(spec) if isinstance(spec, str) else None
            deps.append(Dependency("PyPI", normalize("PyPI", name),
                                   exact.group(1) if exact else None, file.path, None,
                                   spec if not exact and isinstance(spec, str) else None))
    return Declarations(deps, data=data)


def _poetry_lock(file: ProjectFile) -> Declarations:
    data = tomllib.loads(file.text)
    if "package" not in data and "metadata" not in data:
        raise ValueError("empty lockfile")
    deps = []
    for pkg in _items(data.get("package")):
        pkg = _table(pkg)
        name = normalize("PyPI", pkg["name"])
        source = _table(pkg.get("source"))
        if source:
            kind, url = source.get("type"), source.get("url")
            if kind == "directory" and isinstance(url, str):
                deps.append(_source("PyPI", name, file.path, "comes from a local path",
                                    local=resolve_path(folder_of(file.path), url), named=True))
            elif not (kind == "legacy" and isinstance(url, str) and _PYPI_INDEX.fullmatch(url)):
                deps.append(_source("PyPI", name, file.path, "comes from a git, file or other non-default source"))
            else:
                deps.append(Dependency("PyPI", name, pkg.get("version"), file.path))
            continue
        deps.append(Dependency("PyPI", name, pkg.get("version"), file.path))
    return Declarations(deps, data=data)


# Cargo -----------------------------------------------------------------------

_CRATES_IO = {"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}


def crate(name: str) -> str:
    return name.lower().replace("_", "-")


def _cargo_lock(file: ProjectFile) -> Declarations:
    data = tomllib.loads(file.text)
    if "package" not in data:
        raise ValueError("empty lockfile")
    deps = []
    for pkg in _items(data.get("package")):
        pkg = _table(pkg)
        source = pkg.get("source")
        if source is None:
            deps.append(_source("crates.io", pkg["name"], file.path, "has no recorded source", named=True))
            continue  # workspace member or local path crate, confirmed during discovery
        if source not in _CRATES_IO:
            deps.append(_source("crates.io", pkg["name"], file.path,
                                "comes from a git repository or a registry other than crates.io"))
            continue
        deps.append(Dependency("crates.io", pkg["name"], pkg.get("version"), file.path))
    return Declarations(deps, data=data)


def cargo_dependency(name: str, spec, file: str, inherited: dict | None = None, root: str = "") -> Dependency:
    if isinstance(spec, str):
        return Dependency("crates.io", name, None, file, None, spec)
    spec = _table(spec)
    if spec.get("workspace") is True:
        base = (inherited or {}).get(name)
        if base is None:
            return _unreadable("crates.io", name, file, "inherits a workspace dependency that is not declared")
        return cargo_dependency(name, base, root or file, None)
    real = spec.get("package", name)
    if not isinstance(real, str):
        raise ValueError("bad crate name")
    if "git" in spec or "registry" in spec or "registry-index" in spec:
        return _source("crates.io", real, file, "comes from a git repository or a registry other than crates.io")
    if "path" in spec:
        path = spec["path"]
        local = resolve_path(folder_of(file), path) if isinstance(path, str) else None
        return _source("crates.io", real, file, "comes from a local path", local=local, named=True)
    version = spec.get("version")
    if version is not None and not isinstance(version, str):
        return _unreadable("crates.io", real, file, "has an unreadable version")
    return Dependency("crates.io", real, None, file, None, version if isinstance(version, str) else None)


def cargo_manifest(file: ProjectFile, inherited: dict | None = None, root: str = "") -> Declarations:
    if file.text is None:
        raise ValueError("manifest is not readable text")
    data = tomllib.loads(file.text)
    workspace = _table(data.get("workspace"))
    if inherited is None and workspace:
        inherited, root = _table(workspace.get("dependencies")), file.path
    deps = []
    sections = [data, *(_table(t) for t in _table(data.get("target")).values())]
    for section in sections:
        for key in ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies",
                    "build_dependencies"):
            for name, spec in _table(section.get(key)).items():
                deps.append(replace(cargo_dependency(name, spec, file.path, inherited, root), file=file.path))
    for table in _table(data.get("patch")).values():
        for name in _table(table):
            deps.append(_source("crates.io", name, file.path, "is replaced by a patch"))
    for name in _table(data.get("replace")):
        deps.append(_source("crates.io", name, file.path, "is replaced by a patch"))
    if data.get("registries"):
        deps.append(_index_gap("crates.io", file.path))
    return Declarations(list(dict.fromkeys(deps)), data=data)


# npm -------------------------------------------------------------------------

_NPM_NAME = r"(?:@[^/@\s:]+/)?[^/@\s:.][^/@\s:]*"
_NPM_ALIAS = re.compile(rf"npm:(?P<name>{_NPM_NAME})(?:@(?P<spec>.*))?")
_NPM_REGISTRY = re.compile(r"https://registry\.(?:npmjs\.org|yarnpkg\.com)/")
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


_NPM_HOST = re.compile(r"https://registry\.(?:npmjs\.org|yarnpkg\.com)/?")
_NPM_TARBALL = re.compile(r"https://registry\.(?:npmjs\.org|yarnpkg\.com)/(?P<name>[^?#]+)/-/(?P<file>[^/?#]+)\.tgz")
MAX_OVERRIDE_DEPTH = 20


def _npm_dependency(name: str, spec, file: str) -> Dependency:
    if not isinstance(spec, str):
        return _unreadable("npm", name, file, "has an unreadable version")
    text = spec.strip()
    installed = None
    if text.startswith("npm:"):
        alias = _NPM_ALIAS.fullmatch(text)
        if not alias:
            return _unreadable("npm", _label(text), file, "is an npm alias that could not be read")
        installed, name, text = name, alias["name"], (alias["spec"] or "").strip()
        if not text:
            return Dependency("npm", name, None, file, installed=installed)
    scheme = _SCHEME.match(text)
    kind = scheme[1].lower() if scheme else ""
    if kind == "workspace":
        return _source("npm", name, file, "comes from a workspace member", workspace=True, installed=installed)
    if kind in ("file", "link", "portal"):
        path = text.split(":", 1)[1]
        local = None if _ARCHIVE.search(path) else resolve_path(folder_of(file), path)
        return _source("npm", name, file, "comes from a local path", local=local, installed=installed)
    if kind.startswith("git") or kind in ("gitlab", "bitbucket", "gist"):
        return _source("npm", name, file, "comes from a Git repository", installed=installed)
    if kind in ("http", "https"):
        return _source("npm", name, file, "comes from a direct URL", installed=installed)
    if kind or ":" in text:
        return _source("npm", name, file, "comes from a non-registry source", installed=installed)
    if text.startswith((".", "/", "~")):
        local = None if _ARCHIVE.search(text) else resolve_path(folder_of(file), text)
        return _source("npm", name, file, "comes from a local path", local=local, installed=installed)
    if "/" in text:
        return _source("npm", name, file, "comes from a Git repository", installed=installed)
    if _ARCHIVE.search(text):
        return _source("npm", name, file, "comes from a local path", installed=installed)
    version = text.lstrip("=v")
    pinned = version if re.fullmatch(r"\d+\.\d+\.\d+", version) else None
    return Dependency("npm", name, pinned, file, None, None if pinned else text or None, installed=installed)


def npm_sections(data: dict, file: str) -> list[Dependency]:
    deps = []
    for section in NPM_SECTIONS:
        deps += [_npm_dependency(name, spec, file) for name, spec in _table(data.get(section)).items()]
    return list(dict.fromkeys(deps))


_SELECTOR_PART = r"[A-Za-z0-9._~!'()*-]+"
_SELECTOR_NAME = re.compile(rf"(?:@{_SELECTOR_PART}/)?{_SELECTOR_PART}")
_REF_ORDER = ("devDependencies", "optionalDependencies", "dependencies", "peerDependencies")
_PNPM_KINDS = {":prod": "dependencies", ":optional": "optionalDependencies", ":peer": "peerDependencies"}


@dataclass(frozen=True)
class _Selector:
    name: str
    spec: str | None = None
    parents: tuple[str, ...] = ()
    kind: str | None = None


def _package_selector(text: str) -> tuple[str, str | None] | None:
    """Split `name[@spec]` at the first `@` after the initial character."""
    text = text.strip()
    cut = text.find("@", 1)
    name, spec = (text, None) if cut < 0 else (text[:cut], text[cut + 1:].strip())
    if not _SELECTOR_NAME.fullmatch(name) or name.rsplit("/", 1)[-1].startswith("."):
        return None
    return name, spec


def _pnpm_selector(key: str) -> _Selector | None:
    """Read `[parent>]target[:prod|:optional|:peer]` with pnpm's override key grammar."""
    key = key.strip()
    if not key or len(key) > 512:
        return None
    cuts = [i for i, ch in enumerate(key) if ch == ">" and i and key[i - 1] not in " |@"]
    if len(cuts) > 1:
        return None
    parents: tuple[str, ...] = ()
    if cuts:
        parent = _package_selector(key[:cuts[0]])
        if parent is None or (parent[1] is not None and (not parent[1] or ":" in parent[1])):
            return None
        parents, key = (parent[0],), key[cuts[0] + 1:].strip()
    kind = None
    for suffix, section in _PNPM_KINDS.items():
        if key.endswith(suffix):
            kind, key = section, key[:-len(suffix)]
            break
    target = _package_selector(key)
    if target is None or (target[1] and ":" in target[1]):
        return None
    return _Selector(target[0], target[1], parents, kind)


def _npm_selector(key: str) -> _Selector | None:
    """Read an `overrides` key: npm's `name[@spec]`, or the `parent>target` form Bun accepts."""
    key = key.strip()
    if not key or len(key) > 512:
        return None
    if any(ch == ">" and i and key[i - 1] not in " |@" for i, ch in enumerate(key)):
        return _pnpm_selector(key)
    target = _package_selector(key)
    return _Selector(*target) if target else None


def _yarn_selector(key: str) -> _Selector | None:
    """Read a Yarn resolution key such as `pkg@range`, `parent/child` or `**/parent/**/child`."""
    key = key.strip()
    if not key or len(key) > 512:
        return None
    if any(ch == ">" and i and key[i - 1] not in " |@" for i, ch in enumerate(key)):
        return _pnpm_selector(key)
    segments = key.split("/")
    parts: list[tuple[str, str | None]] = []
    i = 0
    while i < len(segments):
        segment = segments[i]
        i += 1
        if segment == "**":
            if i == len(segments):
                return None
            continue
        if segment.startswith("@"):
            if i == len(segments):
                return None
            segment = f"{segment}/{segments[i]}"
            i += 1
        part = _package_selector(segment)
        if part is None or part[1] == "":
            return None
        parts.append(part)
    if not parts:
        return None
    name, spec = parts[-1]
    if spec and spec.startswith("intersects:"):
        spec = spec.removeprefix("intersects:")
    return _Selector(name, spec, tuple(p[0] for p in parts[:-1]))


def _npm_overrides(data: dict, file: str) -> list[Dependency]:
    direct = {}
    for section in _REF_ORDER:
        for name, spec in _table(data.get(section)).items():
            if spec:
                direct.setdefault(name, spec)
    out: list[Dependency] = []

    def bad(key) -> None:
        out.append(_unreadable("npm", _label(key), file, "is an npm override RepoGuard cannot read"))

    def one(sel: _Selector, spec, npm: bool = False) -> None:
        if not isinstance(spec, str):
            return bad(sel.name)
        if npm and spec in ("", "*"):
            return  # npm leaves the declared range in place
        if spec.startswith("$"):
            ref = direct.get(spec[1:])
            if not isinstance(ref, str):
                return bad(spec)
            spec = ref
        if spec.strip() == "-":
            return bad(sel.name)
        dep = _npm_dependency(sel.name, spec, file)
        if sel.spec == "" and (sel.parents or sel.kind or "*" in sel.name or dep.version is None
                               or dep.installed):
            return bad(f"{sel.name}@")
        if "*" in sel.name:
            if dep.installed and "*" not in dep.name:
                out.append(replace(dep, override=True, parents=sel.parents, kind=sel.kind))
            out.append(_unreadable("npm", _label(sel.name), file,
                                   "is a wildcard override whose packages could not be identified"))
            return
        selector = sel.spec if sel.spec not in (None, "", "*") else None
        out.append(replace(dep, override=True, selector=selector, parents=sel.parents, kind=sel.kind))

    def walk(table, depth: int, read, parents: tuple[str, ...] = ()) -> None:
        if table is None:
            return
        if not isinstance(table, dict) or depth > MAX_OVERRIDE_DEPTH:
            return bad("overrides")
        npm = read is _npm_selector
        for key, spec in table.items():
            sel = read(key)
            if sel is None:
                bad(key)
                continue
            if npm:
                sel = replace(sel, parents=parents + sel.parents, spec=sel.spec or None)
            if isinstance(spec, dict) and npm:
                children = dict(spec)
                own = children.pop(".", None)
                if own is None:
                    own = sel.spec
                if own is not None:
                    one(sel, own, True)
                walk(children, depth + 1, read, (*sel.parents, sel.name))
            else:
                one(sel, spec, npm)

    walk(data.get("overrides"), 0, _npm_selector)
    walk(data.get("resolutions"), 0, _yarn_selector)
    pnpm = data.get("pnpm")
    if pnpm is not None:
        if not isinstance(pnpm, dict):
            bad("pnpm")
        else:
            rules, problems = _pnpm_rules(pnpm.get("overrides"))
            for key, reason in problems:
                out.append(_unreadable("npm", _label(key), file, reason))
            walk(rules, 0, _pnpm_selector)
            for key in ("packageExtensions", "patchedDependencies"):
                if pnpm.get(key):
                    bad(f"pnpm.{key}")
    if data.get("patchedDependencies"):
        bad("patchedDependencies")
    return out


def _pnpm_rules(table) -> tuple[object, list[tuple[str, str]]]:
    """The selectors of a pnpm `overrides` map, including the `overrides.rules` form, and wrapper problems."""
    if not isinstance(table, dict) or not isinstance(table.get("rules"), dict):
        return table, []
    problems = [(f"overrides.{key}", "is an unsupported pnpm overrides setting")
                for key in table if key not in ("rules", "unused")]
    if table.get("unused", "warn") not in ("warn", "ignore"):
        problems.append(("overrides.unused", "has an invalid pnpm overrides setting"))
    return table["rules"], problems


def pnpm_overrides(table, file: str) -> list[Dependency]:
    return _npm_overrides({"pnpm": {"overrides": table}}, file)


def _is_npm_registry(url) -> bool:
    return isinstance(url, str) and bool(_NPM_HOST.fullmatch(url.strip()))


def _package_json(file: ProjectFile) -> Declarations:
    data = json.loads(file.text)
    if not isinstance(data, dict):
        raise ValueError("bad package.json")
    deps = npm_sections(data, file.path) + _npm_overrides(data, file.path)
    return Declarations(list(dict.fromkeys(deps)), data=data)


def _tarball_matches(resolved: str, name: str, version) -> bool:
    match = _NPM_TARBALL.fullmatch(resolved)
    if not match or not isinstance(version, str):
        return False
    package = re.sub(r"%2[fF]", "/", match["name"])
    base = name.rsplit("/", 1)[-1]
    return package == name and match["file"] in (f"{base}-{version}", f"{base}-{version.split('+', 1)[0]}")


def _locked_npm(name: str, info: dict, file: str, bundled: bool = False) -> Dependency:
    version, resolved = info.get("version"), info.get("resolved")
    installed = None
    if isinstance(version, str) and version.startswith("npm:"):
        alias = _NPM_ALIAS.fullmatch(version)
        if not alias or not alias["spec"]:
            return _unreadable("npm", _label(version), file, "is an npm alias that could not be read")
        installed, name, version = name, alias["name"], alias["spec"]
    if isinstance(version, str) and (":" in version or "/" in version):
        return _source("npm", name, file, "comes from a Git, file or other non-registry source")
    if resolved is None:
        return Dependency("npm", name, version, file, installed=installed,
                          unverified=None if bundled else "has no recorded download location")
    if not (isinstance(resolved, str) and _NPM_REGISTRY.match(resolved)):
        return _source("npm", name, file, "comes from a Git, file or other non-registry source")
    if not _tarball_matches(resolved, name, version):
        return Dependency("npm", name, version, file, installed=installed,
                          unverified="has a download location that does not match its name and version")
    return Dependency("npm", name, version, file, installed=installed)


def _tarball_identity(dep: Dependency, info: dict) -> Dependency | None:
    """The package a mismatched npm tarball location actually names."""
    resolved = info.get("resolved")
    if dep.unsupported or not dep.unverified or not isinstance(resolved, str):
        return None
    match = _NPM_TARBALL.fullmatch(resolved)
    if not match:
        return None
    package = re.sub(r"%2[fF]", "/", match["name"])
    if not re.fullmatch(_NPM_NAME, package):
        return None
    base = package.rsplit("/", 1)[-1]
    version = match["file"].removeprefix(f"{base}-") if match["file"].startswith(f"{base}-") else None
    if package == dep.name and version in (None, dep.version):
        return None
    return Dependency("npm", package, version or None, dep.file,
                      unverified=f"is downloaded by the lockfile entry for {dep.name}")


def _bundles(info: dict, name: str) -> bool:
    listed = info.get("bundleDependencies", info.get("bundledDependencies"))
    return listed is True or (isinstance(listed, list) and name in listed)


def npm_resolve(packages: dict, start: str, name: str) -> str | None:
    """The lockfile path Node would resolve for `name` from the entry at `start`."""
    parts = start.split("/") if start else []
    while True:
        if not parts or parts[-1] != "node_modules":
            path = "/".join([*parts, "node_modules", name])
            if isinstance(packages.get(path), dict):
                return path
        if not parts:
            return None
        parts.pop()


def _npm_parent(path: str) -> tuple[str, str]:
    parent, installed = path.rsplit("node_modules/", 1)
    return parent.rstrip("/"), installed


def _bundled_paths(packages: dict) -> set[str]:
    """Entries npm places inside a dependency's bundle, following arborist's getBundler."""
    children: dict[str, list[str]] = {}
    for path in packages:
        if "node_modules/" in path:
            children.setdefault(_npm_parent(path)[0], []).append(path)
    bundled: set[str] = set()
    for root, info in packages.items():
        if "node_modules/" not in root or root in bundled:
            continue
        info = _table(info)
        pending = [c for c in children.get(root, []) if _bundles(info, _npm_parent(c)[1])]
        while pending:
            path = pending.pop()
            if path in bundled:
                continue
            bundled.add(path)
            pending += children.get(path, [])
            entry = _table(packages[path])
            for section in ("dependencies", "optionalDependencies", "peerDependencies"):
                refs = entry.get(section)
                for name in refs if isinstance(refs, dict) else ():
                    target = npm_resolve(packages, path, name)
                    if target is not None and _npm_parent(target)[0] == root:
                        pending.append(target)
    return bundled


def _package_lock(file: ProjectFile) -> Declarations:
    data = _table(json.loads(file.text))
    deps = []
    extra: list[Dependency] = []
    if "packages" in data:
        packages = _table(data["packages"])
        if not packages:
            raise ValueError("empty lockfile")
        verified: set[str] = set()
        in_bundle = _bundled_paths(packages)
        entries: dict[str, Dependency] = {}
        for path in sorted(packages, key=lambda p: p.count("node_modules/")):
            info = _table(packages[path])
            if "node_modules/" not in path:
                continue
            parent, installed = _npm_parent(path)
            name = info.get("name") or installed
            if info.get("link"):
                target = info.get("resolved")
                local = resolve_path(folder_of(file.path), target) if isinstance(target, str) else None
                entries[path] = _source("npm", name, file.path, "comes from a local path", local=local)
                continue
            bundled = info.get("inBundle") is True and parent in verified and path in in_bundle
            dep = _locked_npm(name, info, file.path, bundled)
            if installed != dep.name and not dep.unsupported:
                dep = replace(dep, installed=installed)
            if not dep.unsupported and not dep.unverified and dep.version:
                verified.add(path)
            entries[path] = dep
            if (actual := _tarball_identity(dep, info)) is not None:
                extra.append(actual)
        deps = [entries[p] for p in packages if p in entries]
    elif "dependencies" in data:
        stack = [(_table(data["dependencies"]), False)]
        while stack:
            table, parent_ok = stack.pop()
            for name, info in table.items():
                info = _table(info)
                bundled = info.get("bundled") is True and parent_ok
                dep = _locked_npm(name, info, file.path, bundled)
                deps.append(dep)
                if (actual := _tarball_identity(dep, info)) is not None:
                    extra.append(actual)
                ok = not dep.unsupported and not dep.unverified and bool(dep.version)
                stack.append((_table(info.get("dependencies")), ok))
    else:
        raise ValueError("empty lockfile")
    return Declarations(deps + extra, data=data)


# Package manager configuration -----------------------------------------------

def _ini_lines(text: str):
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";", "[")):
            continue
        yield number, line


def _npmrc_pairs(text: str):
    for _, line in _ini_lines(text):
        key, sep, value = line.partition("=")
        yield key.strip().strip("\"'").lower(), (value.strip().strip("\"'") if sep else None)


def _npmrc(file: ProjectFile) -> Declarations:
    deps = []
    for key, value in _npmrc_pairs(file.text):
        if key == "registry" or key.endswith(":registry"):
            if not _is_npm_registry(value):
                deps.append(_index_gap("npm", file.path))
    return Declarations(list(dict.fromkeys(deps)))


def legacy_peer_deps(file: ProjectFile) -> bool:
    """Whether an .npmrc file turns on npm's legacy-peer-deps setting."""
    enabled = False
    for key, value in _npmrc_pairs(file.text or ""):
        if key == "legacy-peer-deps":
            enabled = value is None or value == "true"
    return enabled


_YARN_TOKEN = r'''"(?:[^"\\]|\\.)*"|'[^']*'|[^\s"']+'''


def _yarn_word(token: str) -> str:
    if token.startswith('"'):
        return json.loads(token)
    return token[1:-1] if token.startswith("'") else token


def _yarnrc(file: ProjectFile) -> Declarations:
    deps = []
    for _, line in _ini_lines(file.text):
        match = re.fullmatch(rf"({_YARN_TOKEN}):?\s+({_YARN_TOKEN})(?:\s+#.*)?", line)
        if not match:
            if re.search(r"registry", line, re.IGNORECASE):
                raise ValueError("bad .yarnrc entry")
            continue
        key = _yarn_word(match[1].removesuffix(":") if not match[1].startswith(("'", '"')) else match[1])
        key = re.sub(r"^--(?:[a-z-]+\.)?", "", key)
        if key == "registry" or key.endswith(":registry"):
            if not _is_npm_registry(_yarn_word(match[2])):
                deps.append(_index_gap("npm", file.path))
    return Declarations(list(dict.fromkeys(deps)))


# A strict YAML subset for package manager settings. Anything else is rejected.

MAX_YAML_DEPTH = 30


def _yaml_scalar(text: str):
    text = text.strip()
    if not text or text in ("~", "null", "Null", "NULL"):
        return None
    if text[0] == '"':
        if len(text) < 2 or text[-1] != '"':
            raise ValueError("bad YAML string")
        try:
            return json.loads(text)
        except ValueError:
            raise ValueError("unsupported YAML string") from None
    if text[0] == "'":
        body = text[1:-1]
        if len(text) < 2 or text[-1] != "'" or "'" in body.replace("''", ""):
            raise ValueError("bad YAML string")
        return body.replace("''", "'")
    if text[0] in "&*!|>%@`{}[]?,#" or text.startswith(("- ", "? ")) or text in ("-", "?"):
        raise ValueError("unsupported YAML value")
    if re.search(r":(\s|$)", text):
        raise ValueError("bad YAML value")
    return text


def _yaml_strip(raw: str) -> str:
    """Remove a trailing comment from a YAML line."""
    quote, i = "", 0
    while i < len(raw):
        ch = raw[i]
        if quote == '"' and ch == "\\":
            i += 2
            continue
        if quote:
            if ch == quote:
                if quote == "'" and raw[i + 1:i + 2] == "'":
                    i += 2
                    continue
                quote = ""
        elif ch in "'\"" and (i == 0 or raw[i - 1] in " \t[{,:-"):
            quote = ch
        elif ch == "#" and (i == 0 or raw[i - 1] in " \t"):
            return raw[:i].rstrip()
        i += 1
    if quote:
        raise ValueError("unterminated YAML string")
    return raw.rstrip()


def _yaml_key_end(text: str) -> int:
    """Index of the colon ending a YAML key, or -1."""
    i = 0
    if text[:1] in ("'", '"'):
        quote, i = text[0], 1
        while i < len(text):
            if quote == '"' and text[i] == "\\":
                i += 2
                continue
            if text[i] == quote:
                if quote == "'" and text[i + 1:i + 2] == "'":
                    i += 2
                    continue
                break
            i += 1
        i += 1
        while i < len(text) and text[i] == " ":
            i += 1
        return i if text[i:i + 1] == ":" else -1
    match = re.search(r":(?=\s|$)", text)
    return match.start() if match else -1


def _yaml_key(text: str) -> str:
    key = _yaml_scalar(text)
    if not isinstance(key, str) or key == "<<":
        raise ValueError("unsupported YAML key")
    return key


class _Flow:
    def __init__(self, text: str):
        self.text, self.i = text, 0

    def space(self) -> None:
        while self.i < len(self.text) and self.text[self.i] in " \t":
            self.i += 1

    def peek(self) -> str:
        self.space()
        return self.text[self.i:self.i + 1]

    def take(self, ch: str) -> None:
        if self.peek() != ch:
            raise ValueError("bad YAML flow collection")
        self.i += 1

    def word(self, key: bool = False) -> str:
        self.space()
        start = self.i
        if self.text[start:start + 1] in ("'", '"'):
            quote = self.text[start]
            self.i += 1
            while self.i < len(self.text):
                ch = self.text[self.i]
                if quote == '"' and ch == "\\":
                    self.i += 2
                    continue
                if ch == quote:
                    if quote == "'" and self.text[self.i + 1:self.i + 2] == "'":
                        self.i += 2
                        continue
                    self.i += 1
                    return self.text[start:self.i]
                self.i += 1
            raise ValueError("unterminated YAML string")
        while self.i < len(self.text):
            ch = self.text[self.i]
            if ch in ",[]{}":
                break
            if ch == ":" and (self.text[self.i + 1:self.i + 2] in ("", " ", "\t", ",", "]", "}")
                              or (key and self.text[self.i + 1:self.i + 2] in ("'", '"', "{", "["))):
                break
            self.i += 1
        return self.text[start:self.i].strip()

    def value(self, depth: int):
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nested too deeply")
        ch = self.peek()
        if ch == "{":
            self.i += 1
            out: dict = {}
            while self.peek() != "}":
                key = _yaml_key(self.word(True))
                if key in out:
                    raise ValueError("duplicate YAML key")
                item = None
                if self.peek() == ":":
                    self.i += 1
                    item = None if self.peek() in (",", "}") else self.value(depth + 1)
                out[key] = item
                if self.peek() != ",":
                    break
                self.i += 1
            self.take("}")
            return out
        if ch == "[":
            self.i += 1
            items: list = []
            while self.peek() != "]":
                items.append(self.value(depth + 1))
                if self.peek() != ",":
                    break
                self.i += 1
            self.take("]")
            return items
        word = self.word()
        if not word:
            raise ValueError("bad YAML flow value")
        return _yaml_scalar(word)


def _yaml_inline(text: str, depth: int):
    if text[:1] in ("{", "["):
        flow = _Flow(text)
        value = flow.value(depth)
        if flow.peek():
            raise ValueError("trailing YAML text")
        return value
    return _yaml_scalar(text)


def _yaml_open(text: str) -> bool:
    """Whether a flow collection continues on the next line."""
    depth, quote, i = 0, "", 0
    while i < len(text):
        ch = text[i]
        if quote == '"' and ch == "\\":
            i += 2
            continue
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"" and (i == 0 or text[i - 1] in " \t[{,:"):
            quote = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        i += 1
    return depth > 0


def read_yaml(text: str) -> dict:
    """Read a YAML mapping of plain settings as data. Raises ValueError on unsupported syntax."""
    lines: list[list] = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = _yaml_strip(raw)
        body = line.lstrip(" ")
        if not body:
            continue
        if body.startswith("\t"):
            raise ValueError("tab indentation in YAML")
        if line in ("---", "..."):
            if lines and line == "---":
                raise ValueError("multiple YAML documents")
            if line == "...":
                lines.append([-1, line])
                continue
            continue
        if lines and lines[-1][0] == -1:
            raise ValueError("content after YAML document end")
        lines.append([len(line) - len(body), body])
    if lines and lines[-1][0] == -1:
        lines.pop()
    if not lines:
        return {}
    pos = 0

    def inline(value: str, depth: int):
        nonlocal pos
        while value[:1] in ("{", "[") and _yaml_open(value):
            if pos >= len(lines):
                raise ValueError("unterminated YAML flow collection")
            value += " " + lines[pos][1]
            pos += 1
        return _yaml_inline(value, depth)

    def is_item(body: str) -> bool:
        return body == "-" or body.startswith("- ")

    def block(indent: int, depth: int):
        nonlocal pos
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nested too deeply")
        if is_item(lines[pos][1]):
            items: list = []
            while pos < len(lines) and lines[pos][0] == indent and is_item(lines[pos][1]):
                body = lines[pos][1][1:]
                rest = body.lstrip(" ")
                offset = indent + 1 + len(body) - len(rest)
                if not rest:
                    pos += 1
                    items.append(block(lines[pos][0], depth + 1)
                                 if pos < len(lines) and lines[pos][0] > indent else None)
                elif is_item(rest) or (rest[:1] not in ("{", "[") and _yaml_key_end(rest) >= 0):
                    lines[pos] = [offset, rest]
                    items.append(block(offset, depth + 1))
                else:
                    pos += 1
                    items.append(inline(rest, depth + 1))
            return items
        out: dict = {}
        while pos < len(lines) and lines[pos][0] == indent and not is_item(lines[pos][1]):
            body = lines[pos][1]
            end = _yaml_key_end(body)
            if end < 0 or body[end + 1:end + 2] not in ("", " "):
                raise ValueError("bad YAML mapping")
            key = _yaml_key(body[:end])
            if key in out:
                raise ValueError("duplicate YAML key")
            value = body[end + 1:].strip()
            pos += 1
            if value:
                out[key] = inline(value, depth + 1)
            elif pos < len(lines) and (lines[pos][0] > indent or (lines[pos][0] == indent
                                                                    and is_item(lines[pos][1]))):
                out[key] = block(lines[pos][0], depth + 1)
            else:
                out[key] = None
        return out

    if lines[0][1][:1] == "{":
        pos = 1
        data = inline(lines[0][1], 0)
    else:
        data = block(lines[0][0], 0)
    if pos != len(lines) or not isinstance(data, dict):
        raise ValueError("unsupported YAML layout")
    return data


def _setting_gap(ecosystem: str, key: str, file: str) -> Dependency:
    return _unreadable(ecosystem, key, file, "changes dependencies in a way RepoGuard does not support")


def _yarn_registries(table: dict, file: str) -> list[Dependency]:
    out = []
    if "npmRegistryServer" in table and not _is_npm_registry(table["npmRegistryServer"]):
        out.append(_index_gap("npm", file))
    pypi = table.get("pypiRegistryServer")
    if "pypiRegistryServer" in table and not (_is_pypi(pypi) or pypi in ("https://pypi.org", "https://pypi.org/")):
        out.append(_index_gap("PyPI", file))
    cargo = table.get("cargoRegistryServer")
    if "cargoRegistryServer" in table and not (isinstance(cargo, str) and re.fullmatch(
            r"(?:sparse\+)?https://index\.crates\.io/?", cargo)):
        out.append(_index_gap("crates.io", file))
    return out


def _yarnrc_yml(file: ProjectFile) -> Declarations:
    data = read_yaml(file.text)
    deps = _yarn_registries(data, file.path)
    for scope in _table(data.get("npmScopes"), "npmScopes").values():
        deps += _yarn_registries(_table(scope, "npmScopes entry"), file.path)
    for rule in _items(data.get("packageRules"), "packageRules"):
        deps += _yarn_registries(_table(rule, "packageRules entry"), file.path)
    if data.get("packageExtensions"):
        deps.append(_setting_gap("npm", "packageExtensions", file.path))
    return Declarations(list(dict.fromkeys(deps)), data=data)


def _is_pnpm_registry(url) -> bool:
    return _is_npm_registry(url) or (isinstance(url, str) and bool(re.fullmatch(
        r"https://registry\.npmjs\.com/?", url.strip())))


_PNPM_UNSUPPORTED = ("packageExtensions", "patchedDependencies", "configDependencies", "include", "pnpmfile",
                     "globalPnpmfile", "ghReleaseTools", "cargo", "python")


def _pnpm_settings(data: dict, file: str, nested: bool = False) -> list[Dependency]:
    deps = []
    urls = [data["registry"]] if data.get("registry") is not None else []
    for key, value in _table(data.get("registries"), "registries").items():
        urls.append(key if isinstance(value, dict) or value is None else value)
    urls += list(_table(data.get("namedRegistries"), "namedRegistries").values())
    if any(not _is_pnpm_registry(u) for u in urls) or data.get("pnprServer"):
        deps.append(_index_gap("npm", file))
    deps += pnpm_overrides(data.get("overrides"), file)
    for key in _PNPM_UNSUPPORTED:
        if data.get(key):
            deps.append(_setting_gap("npm", key, file))
    configs = data.get("packageConfigs")
    if configs is not None:
        if nested:
            raise ValueError("nested packageConfigs")
        entries = configs if isinstance(configs, list) else list(_table(configs, "packageConfigs").values())
        for entry in entries:
            deps += _pnpm_settings(_table(entry, "packageConfigs entry"), file, True)
    return deps


def _pnpm_workspace(file: ProjectFile) -> Declarations:
    data = read_yaml(file.text)
    return Declarations(list(dict.fromkeys(_pnpm_settings(data, file.path))), data=data)


class _PipConfig(configparser.RawConfigParser):
    def optionxform(self, optionstr: str) -> str:
        return optionstr.lower().replace("_", "-").removeprefix("--")


def _pip_conf(file: ProjectFile) -> Declarations:
    parser = _PipConfig()
    try:
        parser.read_string(file.text)
    except configparser.Error as exc:
        raise ValueError("bad pip configuration") from exc
    deps = []
    sections = [parser.defaults(), *(parser[s] for s in parser.sections())]
    for section in sections:
        for key, value in section.items():
            values = value.split()
            if key in ("index-url", "extra-index-url", "pypi-url") and any(not _is_pypi(v) for v in values):
                deps.append(_index_gap("PyPI", file.path))
            elif key == "find-links" and values:
                deps.append(_index_gap("PyPI", file.path))
            elif key == "no-index" and value.strip().lower() not in ("0", "false", "no", "off", "n", "f"):
                deps.append(_index_gap("PyPI", file.path))
    return Declarations(list(dict.fromkeys(deps)))


def _bun_registry(value) -> bool:
    url = value.get("url") if isinstance(value, dict) else value
    if not isinstance(url, str):
        return False
    return _is_npm_registry(re.sub(r"^https://[^/@?#\s]+@", "https://", url.strip()))


_CRATES_IO_SETTINGS = {"protocol", "token", "credential-provider", "min-publish-age"}


def cargo_includes(data: dict) -> list[tuple[str, bool]]:
    out = []
    for item in _items(data.get("include"), "include list"):
        path, optional = (item.get("path"), item.get("optional", False)) if isinstance(item, dict) else (item, False)
        if not isinstance(path, str) or not path.endswith(".toml") or not isinstance(optional, bool):
            raise ValueError("bad Cargo include")
        out.append((path, optional))
    return out


def cargo_config(file: ProjectFile) -> Declarations:
    if file.text is None:
        raise ValueError("configuration file is not readable text")
    data = tomllib.loads(file.text)
    cargo_includes(data)
    deps = []
    for name, source in _table(data.get("source")).items():
        source = _table(source)
        if name != "crates-io" or source.get("replace-with") or (
                "registry" in source and source["registry"] not in
                ("https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/")):
            deps.append(_index_gap("crates.io", file.path))
    for name, registry in _table(data.get("registries")).items():
        registry = _table(registry)
        if name != "crates-io" or not set(registry) <= _CRATES_IO_SETTINGS \
                or registry.get("protocol", "sparse") not in ("git", "sparse"):
            deps.append(_index_gap("crates.io", file.path))
    if _table(data.get("registry")).get("default") not in (None, "crates-io"):
        deps.append(_index_gap("crates.io", file.path))
    if data.get("patch") or data.get("paths"):
        deps.append(_source("crates.io", "This file", file.path, "replaces crates with other sources"))
    if "lockfile-path" in _table(data.get("resolver")):
        deps.append(_setting_gap("crates.io", "resolver.lockfile-path", file.path))
    return Declarations(list(dict.fromkeys(deps)), data=data)


def _toml_conf(file: ProjectFile) -> Declarations:
    if file.name in ("config", "config.toml"):
        return cargo_config(file)
    data = tomllib.loads(file.text)
    deps = []
    if file.name == "uv.toml":
        if _uv_indexes(data):
            deps.append(_index_gap("PyPI", file.path))
        deps += _uv_changes(data, "", file.path, ("override-dependencies", "constraint-dependencies", "sources",
                                                  "dependency-metadata"))
    elif file.name == "pdm.toml":
        pypi = _table(data.get("pypi"))
        urls = [pypi["url"]] if "url" in pypi else []
        urls += [v.get("url") for v in pypi.values() if isinstance(v, dict) and "url" in v]
        if any(not _is_pypi(u) for u in urls):
            deps.append(_index_gap("PyPI", file.path))
    elif file.name == "poetry.toml":
        for repo in _table(data.get("repositories")).values():
            url = repo.get("url") if isinstance(repo, dict) else repo
            if not _is_pypi(url):
                deps.append(_index_gap("PyPI", file.path))
    elif file.name == "bunfig.toml":
        install = _table(data.get("install"), "install table")
        registries = [install["registry"]] if "registry" in install else []
        registries += list(_table(install.get("scopes"), "scopes table").values())
        if any(not _bun_registry(r) for r in registries):
            deps.append(_index_gap("npm", file.path))
    return Declarations(list(dict.fromkeys(deps)), data=data)


def read_config(file: ProjectFile) -> Declarations:
    if file.text is None:
        raise ValueError("configuration file is not readable text")
    readers = {".npmrc": _npmrc, ".yarnrc": _yarnrc, ".yarnrc.yml": _yarnrc_yml, "pip.conf": _pip_conf,
               "pip.ini": _pip_conf, "pnpm-workspace.yaml": _pnpm_workspace}
    return readers.get(file.name, _toml_conf)(file)


PARSERS = {
    "requirements.txt": _requirements,
    "pyproject.toml": _pyproject,
    "pipfile": _pipfile,
    "pipfile.lock": _pipfile_lock,
    "poetry.lock": _poetry_lock,
    "cargo.lock": _cargo_lock,
    "package.json": _package_json,
    "package-lock.json": _package_lock,
}


LOCKFILES = {"pipfile.lock", "poetry.lock", "cargo.lock", "package-lock.json"}


def read_declarations(file: ProjectFile) -> Declarations:
    """Raises ValueError, TypeError, KeyError or AttributeError on malformed input."""
    if file.text is None:
        raise ValueError("dependency file is not readable text")
    found = read_config(file) if is_config_file(file) else PARSERS.get(file.name, _requirements)(file)
    for dep in found.deps:
        if not isinstance(dep.name, str) or not (dep.version is None or isinstance(dep.version, str)):
            raise ValueError("unexpected dependency entry")
    if file.name in LOCKFILES:
        found.deps = [_unreadable(d.ecosystem, d.name, d.file, "has no locked version", d.line)
                      if not d.unsupported and not d.version and not d.constraint else d for d in found.deps]
    return found


def parse_dependencies(file: ProjectFile) -> list[Dependency]:
    return read_declarations(file).deps
