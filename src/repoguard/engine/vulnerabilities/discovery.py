"""Collects the dependencies of a project from files that were already read."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import replace

from repoguard.engine.model import CheckResult, Context, GapKind, ProjectFile
from repoguard.engine.vulnerabilities.constraints import parse_constraint
from repoguard.engine.vulnerabilities.dependencies import (
    DECLARATION, NPM_SECTIONS, SUPPORTED, Declarations, Dependency, apply_uv_sources, cargo_config, cargo_includes,
    cargo_manifest, crate, folder_of, is_config_file, is_dependency_file, is_requirements_file,
    is_unsupported_dependency_file, join, legacy_peer_deps, normalize, read_declarations, resolve_path, uv_sources,
)
from repoguard.engine.vulnerabilities.dependencies import npm_resolve as _npm_resolve
from repoguard.engine.vulnerabilities.versions import ecosystem_parser, version_key

LOCK_FOR = {"package.json": "package-lock.json", "pyproject.toml": "poetry.lock",
            "cargo.toml": "cargo.lock", "pipfile": "pipfile.lock"}
MANIFEST_FOR = {"PyPI": "pyproject.toml", "npm": "package.json", "crates.io": "cargo.toml"}
PARSE_ERRORS = (ValueError, TypeError, KeyError, AttributeError, RecursionError)
MAX_INCLUDE_DEPTH = 20
MAX_INCLUDES = 200
MAX_WORKSPACE_PATTERNS = 200

SOURCE_GAP = "Unsupported dependency source"
DECLARATION_GAP = "Missing or unreadable dependency declaration"
MISMATCH_GAP = "Manifest and lockfile mismatch"
REFERENCE_GAP = "Dependency not covered by reference data"


def _names(items) -> str:
    items = sorted(set(items))
    more = f" and {len(items) - 5} more" if len(items) > 5 else ""
    return ", ".join(items[:5]) + more


def _glob(pattern: str) -> re.Pattern | None:
    pattern = pattern.strip().removeprefix("./").rstrip("/")
    if not pattern or len(pattern) > 200 or pattern.startswith("/") or ".." in pattern.split("/") \
            or pattern.count("*") + pattern.count("?") > 6 or any(ch in pattern for ch in "{}[]()\\!$~"):
        return None
    if any("**" in part and part != "**" for part in pattern.split("/")):
        return None
    out = []
    for i, part in enumerate(pattern.split("/")):
        if part == "**":
            out.append("(?:[^/]+/)*" if i < pattern.count("/") else ".*")
            continue
        piece = "".join("[^/]*" if ch == "*" else "[^/]" if ch == "?" else re.escape(ch) for ch in part)
        out.append(piece + ("/" if i < pattern.count("/") else ""))
    return re.compile("".join(out))


def _members(root: str, patterns, excluded=(), bad: list | None = None) -> callable:
    bad = [] if bad is None else bad
    if not isinstance(patterns, list) or len(patterns) > MAX_WORKSPACE_PATTERNS:
        bad.append("workspace members")
        return lambda folder: False
    if not isinstance(excluded, (list, tuple)) or len(excluded) > MAX_WORKSPACE_PATTERNS:
        bad.append("workspace exclusions")
        excluded = ()
    include, exclude = [], []
    for item in patterns:
        rx = _glob(item.removeprefix("!")) if isinstance(item, str) else None
        if rx is None:
            bad.append(str(item)[:80])
            continue
        (exclude if item.startswith("!") else include).append(rx)
    for item in excluded:
        rx = _glob(item) if isinstance(item, str) else None
        if rx is None:
            bad.append(str(item)[:80])
        else:
            exclude.append(rx)

    def member(folder: str) -> bool:
        if folder == root or (root and not folder.startswith(root + "/")):
            return False
        rel = folder[len(root) + 1:] if root else folder
        return any(rx.fullmatch(rel) for rx in include) and not any(rx.fullmatch(rel) for rx in exclude)
    return member


def _satisfies(dep: Dependency, version: str | None) -> bool | None:
    """Whether a locked version meets a manifest declaration, or None if that cannot be told."""
    if dep.version is None and not dep.constraint:
        return True
    scheme = ecosystem_parser(dep.ecosystem)
    locked = version_key(scheme, version) if version is not None else None
    if locked is None:
        return None
    if dep.version is not None:
        wanted = version_key(scheme, dep.version)
        return None if wanted is None else wanted == locked
    constraint = parse_constraint(dep.ecosystem, dep.constraint, dep.syntax)
    if constraint is None:
        return None
    return any(iv.contains(locked) for iv in constraint.intervals)


def _readable_version(dep: Dependency) -> bool:
    if dep.version is not None:
        return version_key(ecosystem_parser(dep.ecosystem), dep.version) is not None
    return dep.constraint is None or parse_constraint(dep.ecosystem, dep.constraint, dep.syntax) is not None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _python_project(data: dict) -> str | None:
    """The name of a Python project whose dependency metadata is declared."""
    project, poetry = _dict(data.get("project")), _dict(_dict(data.get("tool")).get("poetry"))
    for table in (project, poetry):
        name = table.get("name")
        if isinstance(name, str) and name.strip():
            return normalize("PyPI", name.strip())
    return None


def _installed(dep: Dependency) -> str:
    return dep.installed or dep.name


def _overridden(rule: Dependency, entry: Dependency) -> bool:
    """Whether a lockfile entry is the package and version an override asks for."""
    return not entry.unsupported and entry.name == rule.name and _satisfies(rule, entry.version) is True


def _cargo_ref(ref) -> tuple[str, str | None, str | None] | None:
    if not isinstance(ref, str):
        return None
    match = re.fullmatch(r"(\S+)(?:\s+(\S+))?(?:\s+\((.+)\))?", ref.strip())
    return match.groups() if match else None


class _Discovery:
    def __init__(self, ctx: Context, result: CheckResult):
        self.ctx, self.result = ctx, result
        self.all = {f.path: f for f in ctx.files}
        self.files = {p: f for p, f in self.all.items() if is_dependency_file(f)}
        self.lowered = {p.lower(): f for p, f in self.files.items()}
        self.parsed: dict[str, Declarations | None] = {}
        self.deps: list[Dependency] = []
        self.covered: dict[str, ProjectFile] = {}  # manifest path -> lockfile covering it
        self.members: dict[str, set[str]] = defaultdict(set)  # lockfile path -> member folders
        self.reported: set[tuple[str, str]] = set()
        self.folders: set[str] = set()
        for path in self.all:
            folder = folder_of(path)
            while folder and folder not in self.folders:
                self.folders.add(folder)
                folder = folder_of(folder)
        self.lower_folders = {f.lower() for f in self.folders}
        self.uv_spaces: list[tuple[ProjectFile, callable]] = []
        self.consumed: set[str] = set()  # files read through a requirements include

    def gap(self, path: str, label: str, text: str, kind: GapKind = GapKind.UNSUPPORTED) -> None:
        reason = f"{label}: {text}"
        if (path, reason) not in self.reported:
            self.reported.add((path, reason))
            self.result.gap(path, reason, kind)

    def sibling(self, folder: str, name: str) -> ProjectFile | None:
        return self.lowered.get(join(folder, name).lower())

    def read(self, file: ProjectFile) -> Declarations | None:
        if file.path not in self.parsed:
            self.ctx.check_time()
            try:
                self.parsed[file.path] = read_declarations(file)
            except PARSE_ERRORS:
                self.parsed[file.path] = None
                self.gap(file.path, DECLARATION_GAP, "This dependency file is empty or could not be read.",
                         GapKind.FAILED)
        return self.parsed[file.path]

    # Requirements includes ---------------------------------------------------

    def requirements(self) -> None:
        done: set[str] = set()
        budget = [MAX_INCLUDES]

        def follow(file: ProjectFile, target: str, line: int, stack: tuple[str, ...]) -> None:
            budget[0] -= 1
            where = f"The include on line {line}"
            if budget[0] < 0 or len(stack) >= MAX_INCLUDE_DEPTH:
                self.gap(file.path, DECLARATION_GAP, "Too many nested requirements includes were found.")
                return
            path = resolve_path(folder_of(file.path), target)
            if path is None:
                self.gap(file.path, SOURCE_GAP, f"{where} points outside this project or cannot be resolved.")
                return
            included = self.all.get(path)
            if path in stack:
                self.gap(file.path, DECLARATION_GAP, f"{where} creates an include cycle through {path}.")
            elif included is None:
                self.gap(file.path, DECLARATION_GAP, f"{where} refers to {path}, which is missing.")
            elif included.text is None:
                self.gap(file.path, DECLARATION_GAP, f"{where} refers to {path}, which could not be read.",
                         GapKind.FAILED)
            elif (included.name in SUPPORTED and included.name != "requirements.txt") or is_config_file(included) \
                    or (is_unsupported_dependency_file(included) and included.name != "constraints.txt"):
                self.gap(file.path, DECLARATION_GAP, f"{where} refers to {path}, an unsupported format.")
            else:
                self.files.setdefault(path, included)
                self.consumed.add(path)
                visit(included, stack)

        def constrain(owner: ProjectFile, target: str, line: int, stack: tuple[str, ...]) -> None:
            """Inspect a constraints file for sources or options that change what is installed."""
            budget[0] -= 1
            where = f"The constraints file on line {line}"
            if budget[0] < 0 or len(stack) >= MAX_INCLUDE_DEPTH:
                self.gap(owner.path, DECLARATION_GAP, "Too many nested requirements includes were found.")
                return
            path = resolve_path(folder_of(owner.path), target)
            if path is None:
                self.gap(owner.path, SOURCE_GAP, f"{where} points outside this project or cannot be resolved.")
                return
            file = self.all.get(path)
            if file is None or file.text is None or path in stack:
                self.gap(owner.path, DECLARATION_GAP,
                         f"{where} refers to {path}, which is missing or could not be read.")
                return
            if (file.name in SUPPORTED and file.name != "requirements.txt") or is_config_file(file) or (
                    is_unsupported_dependency_file(file) and file.name != "constraints.txt"):
                self.gap(owner.path, DECLARATION_GAP, f"{where} refers to {path}, an unsupported format.")
                return
            try:
                found = read_declarations(file)
            except PARSE_ERRORS:
                self.gap(owner.path, DECLARATION_GAP, f"{where} refers to {path}, which could not be read.",
                         GapKind.FAILED)
                return
            self.files.setdefault(path, file)
            self.consumed.add(path)
            for dep in found.deps:
                if dep.unsupported:
                    self.deps.append(replace(dep, local=None, workspace=False))
                elif not _readable_version(dep):
                    self.gap(path, DECLARATION_GAP, f"The constraint for {dep.name} could not be read.")
            stack = (*stack, path)
            for inner, number in found.constraints:
                constrain(file, inner, number, stack)
            for inner, number in found.includes:
                follow(file, inner, number, stack)

        def visit(file: ProjectFile, stack: tuple[str, ...]) -> None:
            if file.path in done:
                return
            found = self.read(file)
            if found is not None:
                here = folder_of(file.path)
                ambiguous = {line for name, line in found.bare
                             if join(here, name).lower() in self.lower_folders or name.lower() in self.lower_folders}
                self.deps += [replace(d, unverified="is also the name of a local folder")
                              if d.line in ambiguous and not d.unsupported else d for d in found.deps]
                stack = (*stack, file.path)
                for target, line in found.constraints:
                    constrain(file, target, line, stack)
                for target, line in found.includes:
                    if budget[0] < 0:
                        break
                    follow(file, target, line, stack)
            done.add(file.path)

        for file in [f for f in self.files.values() if is_requirements_file(f)]:
            visit(file, ())

    def cargo_configs(self) -> None:
        """Read the files Cargo configuration includes."""
        budget = [MAX_INCLUDES]

        def visit(owner: ProjectFile, data: dict, stack: tuple[str, ...]) -> None:
            for target, optional in cargo_includes(data):
                budget[0] -= 1
                if budget[0] < 0 or len(stack) >= MAX_INCLUDE_DEPTH:
                    self.gap(owner.path, DECLARATION_GAP, "Too many nested Cargo configuration includes were found.")
                    return
                path = resolve_path(folder_of(owner.path), target)
                if path is None:
                    self.gap(owner.path, SOURCE_GAP, "A Cargo configuration include points outside this project "
                                                     "or cannot be resolved.")
                    continue
                file = self.all.get(path)
                if path in stack:
                    self.gap(owner.path, DECLARATION_GAP, f"A Cargo configuration include cycles through {path}.")
                    continue
                if file is None:
                    if not optional:
                        self.gap(owner.path, DECLARATION_GAP,
                                 f"The Cargo configuration include {path} is missing.")
                    continue
                try:
                    found = cargo_config(file)
                except PARSE_ERRORS:
                    self.gap(owner.path, DECLARATION_GAP, f"The Cargo configuration include {path} could not be "
                                                          "read.", GapKind.FAILED)
                    continue
                self.files.setdefault(path, file)
                self.deps += found.deps
                visit(file, found.data, (*stack, path))

        for file in list(self.files.values()):
            if file.name in ("config", "config.toml") and is_config_file(file):
                found = self.read(file)
                if found is not None:
                    visit(file, found.data, (file.path,))

    # Workspaces --------------------------------------------------------------

    def members_of(self, file: ProjectFile, patterns, excluded=()) -> callable:
        bad: list[str] = []
        member = _members(folder_of(file.path), patterns, excluded, bad)
        if bad:
            self.gap(file.path, DECLARATION_GAP, f"The workspace pattern {_names(bad)} could not be read.")
        return member

    def _npm_patterns(self, file: ProjectFile, data: dict) -> callable:
        patterns = data["workspaces"]
        if isinstance(patterns, dict):
            patterns = patterns.get("packages")
        return self.members_of(file, patterns)

    def link_workspaces(self) -> None:
        self._uv_workspaces()
        for file in list(self.files.values()):
            if file.name == "package.json" and (found := self.read(file)) is not None and "workspaces" in found.data:
                self._npm_patterns(file, found.data)
        for path, file in list(self.files.items()):
            lock_name = LOCK_FOR.get(file.name)
            if not lock_name:
                continue
            folder = folder_of(path)
            lock = self.sibling(folder, lock_name)
            if lock is None:
                continue
            self.covered[path] = lock
            if file.name == "package.json":
                self._npm_workspace(file, lock)
            elif file.name == "cargo.toml":
                self._cargo_workspace(file, lock)

    def _npm_workspace(self, root: ProjectFile, lock: ProjectFile) -> None:
        manifest, locked = self.read(root), self.read(lock)
        if manifest is None or locked is None or "workspaces" not in manifest.data:
            return
        folder = folder_of(root.path)
        member = self._npm_patterns(root, manifest.data)
        packages = locked.data.get("packages") if isinstance(locked.data.get("packages"), dict) else {}
        for path, file in self.files.items():
            inner = folder_of(path)
            if file.name != "package.json" or path in self.covered or not member(inner):
                continue
            if self.sibling(inner, "package-lock.json"):
                continue
            rel = inner[len(folder) + 1:] if folder else inner
            if rel in packages:
                self.covered[path] = lock
                self.members[lock.path].add(inner)
            else:
                self.gap(path, MISMATCH_GAP, f"{lock.path} does not list this workspace member.")

    def _cargo_workspace(self, root: ProjectFile, lock: ProjectFile) -> None:
        try:
            manifest = cargo_manifest(root)
        except PARSE_ERRORS:
            return
        self.parsed[root.path] = manifest
        locked = self.read(lock)
        workspace = manifest.data.get("workspace")
        if locked is None or not isinstance(workspace, dict):
            return
        folder = folder_of(root.path)
        member = self.members_of(root, workspace.get("members", []), workspace.get("exclude", []))
        local = {crate(p["name"]) for p in locked.data.get("package", [])
                 if isinstance(p, dict) and "source" not in p and isinstance(p.get("name"), str)}
        inherited = workspace.get("dependencies") if isinstance(workspace.get("dependencies"), dict) else {}
        pending = [d.local for d in manifest.deps if d.local is not None]
        for path, file in self.files.items():
            if file.name == "cargo.toml" and member(folder_of(path)):
                pending.append(folder_of(path))
        while pending:
            inner = pending.pop()
            file = self.sibling(inner, "cargo.toml")
            if file is None or file.path in self.covered or self.sibling(inner, "cargo.lock"):
                continue
            if folder and not inner.startswith(folder + "/"):
                continue
            try:
                found = cargo_manifest(file, inherited, root.path)
            except PARSE_ERRORS:
                self.gap(file.path, DECLARATION_GAP, "This Cargo manifest could not be read.", GapKind.FAILED)
                continue
            package = found.data.get("package")
            name = package.get("name") if isinstance(package, dict) else None
            if not isinstance(name, str) or crate(name) not in local:
                if member(inner):
                    self.gap(file.path, MISMATCH_GAP, f"{lock.path} does not list this workspace member.")
                continue
            self.parsed[file.path] = found
            self.covered[file.path] = lock
            self.members[lock.path].add(inner)
            pending += [d.local for d in found.deps if d.local is not None]

    def _uv_workspaces(self) -> None:
        projects = [f for f in self.files.values() if f.name == "pyproject.toml"]
        for root in projects:
            found = self.read(root)
            if found is None:
                continue
            space = _dict(_dict(found.data.get("tool")).get("uv")).get("workspace")
            if space is None:
                continue
            if not isinstance(space, dict):
                self.gap(root.path, DECLARATION_GAP, "The uv workspace could not be read.")
                continue
            member = self.members_of(root, space.get("members", []), space.get("exclude", []))
            self.uv_spaces.append((root, member))
            shared = uv_sources(found.data)
            if not shared:
                continue
            for file in projects:
                if not member(folder_of(file.path)) or (info := self.read(file)) is None:
                    continue
                own = uv_sources(info.data)
                inherited = {k: v for k, v in shared.items() if k not in own}
                info.deps = apply_uv_sources(info.deps, inherited, root.path)

    # Local projects ----------------------------------------------------------

    def local_ok(self, dep: Dependency) -> bool:
        """Whether a local or workspace dependency points to a project inspected here."""
        manifest = MANIFEST_FOR[dep.ecosystem]
        owner = self.files.get(dep.file)
        if dep.workspace:
            return self._workspace_member(dep, owner) is not None
        if dep.local is None:
            return False
        target = self.sibling(dep.local, manifest)
        if target is None:
            return False
        if dep.ecosystem == "crates.io":
            lock = owner if owner.name == "cargo.lock" else self.covered.get(dep.file)
            if lock is None or self.covered.get(target.path) is not lock:
                return False
            found = self.manifest(target)
            name = _dict(found.data.get("package")).get("name") if found else None
            return isinstance(name, str) and crate(name) == crate(dep.name)
        if dep.ecosystem == "npm" and owner.name == "package-lock.json":
            return self.covered.get(target.path) is owner
        found = self.read(target)
        if found is None:
            return False
        if dep.ecosystem == "PyPI":
            name = _python_project(found.data)
            return name is not None and (not dep.named or name == dep.name)
        return True

    def _workspace_member(self, dep: Dependency, owner: ProjectFile) -> ProjectFile | None:
        manifest = MANIFEST_FOR[dep.ecosystem]
        lock = self.covered.get(dep.file)
        if dep.ecosystem == "npm":
            if lock is None:
                return None
            for folder in self.members[lock.path] | {folder_of(lock.path)}:
                file = self.sibling(folder, manifest)
                found = self.read(file) if file else None
                if found and found.data.get("name") == dep.name:
                    return file
            return None
        here = folder_of(owner.path)
        for file, member in self.uv_spaces:
            root = folder_of(file.path)
            if here != root and not member(here):
                continue
            for other in self.files.values():
                inner = folder_of(other.path)
                if other.name != manifest or not (inner == root or member(inner)):
                    continue
                info = self.read(other)
                if info and _python_project(info.data) == dep.name:
                    return other
        return None

    # Manifest and lockfile ---------------------------------------------------

    def manifest(self, file: ProjectFile) -> Declarations | None:
        if file.name != "cargo.toml":
            return self.read(file)
        if file.path not in self.parsed:
            try:
                self.parsed[file.path] = cargo_manifest(file)
            except PARSE_ERRORS:
                self.parsed[file.path] = None
                self.gap(file.path, DECLARATION_GAP, "This Cargo manifest could not be compared with its lockfile.",
                         GapKind.FAILED)
        return self.parsed[file.path]

    def reconcile(self, file: ProjectFile, lock: ProjectFile) -> None:
        declared, locked = self.manifest(file), self.read(lock)
        if declared is None:
            return
        if locked is None:
            self.gap(file.path, MISMATCH_GAP, f"{lock.path} could not be used, so the manifest was checked instead.")
            self.deps += declared.deps
            return
        key = crate if file.name == "cargo.toml" else (lambda n: n)
        index: dict[str, list[Dependency]] = defaultdict(list)
        for dep in locked.deps:
            index[key(dep.name)].append(dep)
        npm = self._npm_lookup(file, lock, locked) if file.name == "package.json" else None
        direct = self._cargo_direct(declared, locked) if file.name == "cargo.toml" else None
        rules = self._npm_rules(lock) if npm else {}
        slots: dict[str, list[Dependency]] = defaultdict(list)
        if npm:
            for dep in locked.deps:
                slots[_installed(dep)].append(dep)
        peers = self._legacy_peers(declared) if npm and self._legacy_peers_on(lock) else set()
        siblings: dict[str, list[Dependency]] = defaultdict(list)
        for dep in declared.deps:
            if not dep.unsupported and not dep.override:
                siblings[key(dep.name)].append(dep)
        missing, mismatched, unclear = [], [], []
        for dep in declared.deps:
            if dep.unsupported:
                if dep.problem == DECLARATION or not self.local_ok(dep):
                    self.deps.append(dep)
                elif dep.ecosystem == "PyPI" and dep.name not in index and not dep.workspace:
                    missing.append(dep.name)
                continue
            if dep.override:
                if not self._override_applied(dep, slots, rules):
                    mismatched.append(dep.name)
                    self.deps.append(dep)
                continue
            if npm:
                candidates = npm(dep)
            elif direct is not None:
                candidates = direct.get(key(dep.name), [])
            else:
                candidates = index.get(key(dep.name), [])
            if npm and (not candidates or not any(_satisfies(dep, c.version) for c in candidates
                                                   if not c.unsupported)):
                entry = npm(dep, True)
                if entry and any(_overridden(r, entry[0]) for r in rules.get(_installed(dep), [])
                                 if not r.parents and r.kind is None):
                    continue
                if not candidates and dep in peers:
                    self.deps.append(dep)
                    continue
            if not candidates:
                missing.append(dep.name)
                self.deps.append(dep)
                continue
            usable = [c for c in candidates if not c.unsupported]
            if not usable:
                if any(c.problem == DECLARATION for c in candidates):
                    self.deps.append(dep)
                continue  # the lockfile entry is a local project or is already reported
            verdicts = [_satisfies(dep, c.version) for c in usable]
            if True in verdicts:
                if file.name in ("cargo.toml", "pyproject.toml") and len(candidates) > 1 and (
                        len(usable) < len(candidates) or not all(v is True for v in verdicts)):
                    group = siblings[key(dep.name)]
                    explained = len(usable) == len(candidates) and len(group) > 1 and all(
                        any(_satisfies(d, c.version) is True for d in group) for c in usable) and all(
                        any(_satisfies(d, c.version) is True for c in usable) for d in group)
                    if not explained:
                        unclear.append(dep.name)
                        self.deps.append(dep)
                continue
            if None in verdicts and self._recorded(file, lock, locked, dep):
                continue
            mismatched.append(dep.name)
            self.deps.append(dep)
        if missing:
            self.gap(file.path, MISMATCH_GAP, f"{lock.path} does not include {_names(missing)}, so the manifest "
                                              "declaration was checked instead.")
        if mismatched:
            self.gap(file.path, MISMATCH_GAP, f"{lock.path} has versions of {_names(mismatched)} that do not "
                                              "match the manifest, so both were checked.")
        if unclear:
            self.gap(file.path, MISMATCH_GAP, f"{lock.path} has several entries for {_names(unclear)}, so the "
                                              "direct dependency could not be identified and both were checked.")

    def _cargo_entries(self, locked: Declarations):
        packages = [p for p in _list(locked.data.get("package")) if isinstance(p, dict)]
        pairs = list(zip(packages, locked.deps))
        by_name: dict[str, list[tuple[dict, Dependency]]] = defaultdict(list)
        for pkg, dep in pairs:
            by_name[crate(dep.name)].append((pkg, dep))

        def find(ref) -> list[tuple[dict, Dependency]]:
            parsed = _cargo_ref(ref)
            if parsed is None:
                return []
            name, version, source = parsed
            return [(pkg, dep) for pkg, dep in by_name.get(crate(name), [])
                    if (version is None or pkg.get("version") == version)
                    and (source is None or str(pkg.get("source", "")).split("#")[0] == source.split("#")[0])]
        return pairs, find

    def _cargo_direct(self, declared: Declarations, locked: Declarations):
        """The lockfile entries the manifest's own package depends on directly."""
        name = _dict(declared.data.get("package")).get("name")
        if not isinstance(name, str):
            return None
        pairs, find = self._cargo_entries(locked)
        own = [pkg for pkg, dep in pairs if "source" not in pkg and crate(dep.name) == crate(name)]
        if len(own) != 1:
            return {}
        direct: dict[str, list[Dependency]] = defaultdict(list)
        for ref in _list(own[0].get("dependencies")):
            for _, dep in find(ref):
                direct[crate(dep.name)].append(dep)
        return direct

    def _npm_rules(self, lock: ProjectFile) -> dict[str, list[Dependency]]:
        """The readable overrides declared by the root manifest of an npm lockfile."""
        rules: dict[str, list[Dependency]] = defaultdict(list)
        root = self.sibling(folder_of(lock.path), "package.json")
        found = self.read(root) if root else None
        for dep in found.deps if found else ():
            if dep.override and not dep.unsupported:
                rules[_installed(dep)].append(dep)
        return rules

    def _override_applied(self, rule: Dependency, slots: dict[str, list[Dependency]],
                          rules: dict[str, list[Dependency]]) -> bool:
        """Whether a lockfile is consistent with an override, or the override does not apply."""
        name = _installed(rule)
        candidates = slots.get(name, [])
        if not candidates:
            return True
        if any(_overridden(rule, c) for c in candidates):
            return True
        if rule.parents and any("*" not in p and p not in slots for p in rule.parents):
            return True
        others = [r for r in rules.get(name, []) if r != rule]
        if rule.selector is not None:
            selector = parse_constraint("npm", rule.selector)
            if selector is not None:
                for c in candidates:
                    locked = version_key(ecosystem_parser("npm"), c.version) if c.version is not None else None
                    if c.unsupported or locked is None or any(iv.contains(locked) for iv in selector.intervals):
                        if not any(_overridden(r, c) for r in others):
                            return False
                return True
        return all(any(_overridden(r, c) for r in others) for c in candidates)

    def _legacy_peers_on(self, lock: ProjectFile) -> bool:
        config = self.sibling(folder_of(lock.path), ".npmrc")
        return config is not None and config.text is not None and legacy_peer_deps(config)

    def _legacy_peers(self, declared: Declarations) -> set[Dependency]:
        """Manifest entries declared only as peer dependencies."""
        other = {name for section in NPM_SECTIONS if section != "peerDependencies"
                 for name in _dict(declared.data.get(section))}
        peers = _dict(declared.data.get("peerDependencies"))
        return {d for d in declared.deps if not d.override and _installed(d) in peers and _installed(d) not in other}

    def _npm_lookup(self, file: ProjectFile, lock: ProjectFile, locked: Declarations):
        packages = locked.data.get("packages")
        if not isinstance(packages, dict):
            top = _dict(locked.data.get("dependencies"))
            entries = dict(zip(top, locked.deps))  # top-level entries are read first

            def lookup_v1(dep: Dependency, any_name: bool = False) -> list[Dependency]:
                entry = entries.get(dep.installed or dep.name)
                return [entry] if entry is not None and (any_name or entry.unsupported or entry.name == dep.name) \
                    else []
            return lookup_v1
        entries = dict(zip((p for p in packages if "node_modules/" in p), locked.deps))
        root = folder_of(lock.path)
        here = folder_of(file.path)
        rel = here[len(root) + 1:] if root and here != root else here if not root else ""

        def lookup(dep: Dependency, any_name: bool = False) -> list[Dependency]:
            installed = dep.installed or dep.name
            path = _npm_resolve(packages, rel, installed)
            if path is None:
                return []
            info = packages[path]
            actual = info.get("name") or installed
            return [entries[path]] if any_name or info.get("link") or actual == dep.name else []
        return lookup

    def _recorded(self, file: ProjectFile, lock: ProjectFile, locked: Declarations, dep: Dependency) -> bool:
        """Whether the lockfile recorded this same declaration for a tag that cannot be compared."""
        if file.name != "package.json" or not isinstance(locked.data.get("packages"), dict):
            return False
        root, here = folder_of(lock.path), folder_of(file.path)
        rel = here[len(root) + 1:] if root and here != root else here if not root else ""
        entry = locked.data["packages"].get(rel)
        if not isinstance(entry, dict):
            return False
        manifest = self.read(file).data
        installed = dep.installed or dep.name
        for section in NPM_SECTIONS:
            wanted = (manifest.get(section) or {}).get(installed)
            seen = entry.get(section)
            if wanted is not None and isinstance(seen, dict) and seen.get(installed) == wanted:
                return True
        return False

    # Assembly ----------------------------------------------------------------

    def run(self) -> tuple[list[Dependency], dict[str, ProjectFile]]:
        self.requirements()
        self.cargo_configs()
        self.link_workspaces()
        for path, file in list(self.files.items()):
            self.ctx.check_time()
            if is_requirements_file(file) or not is_dependency_file(file) or path in self.consumed:
                continue
            if path in self.covered:
                self.reconcile(file, self.covered[path])
            elif is_unsupported_dependency_file(file):
                self.gap(path, DECLARATION_GAP, "This dependency file format is not supported yet.")
            elif (found := self.read(file)) is not None:
                if file.name == "cargo.lock":
                    self.deps += self._cargo_locals(file, found)
                    self._cargo_links(file, found)
                    continue
                self.deps += found.deps
                if file.name == "package-lock.json":
                    self._npm_links(file, found)
                elif file.name == "poetry.lock":
                    self._poetry_links(file, found)
        kept = []
        for dep in dict.fromkeys(self.deps):
            if not dep.unsupported:
                if not _readable_version(dep):
                    self.gap(dep.file, DECLARATION_GAP, f"The version of {dep.name} could not be read.")
                    dep = replace(dep, unverified=dep.unverified or "has an unreadable version")
                elif dep.unverified:
                    self.gap(dep.file, SOURCE_GAP, f"{dep.name} {dep.unverified}, so its source is unconfirmed.")
                kept.append(dep)
            elif dep.problem == DECLARATION:
                self.gap(dep.file, DECLARATION_GAP, f"{dep.name} {dep.unsupported}.")
            elif not self.local_ok(dep):
                self.gap(dep.file, SOURCE_GAP, f"{dep.name} {dep.unsupported}, so it was not checked.")
        return kept, self.files

    def _cargo_locals(self, lock: ProjectFile, found: Declarations) -> list[Dependency]:
        root = folder_of(lock.path)
        known = set()
        for folder in self.members[lock.path] | {root}:
            file = self.sibling(folder, "cargo.toml")
            manifest = self.manifest(file) if file else None
            package = manifest.data.get("package") if manifest else None
            if isinstance(package, dict) and isinstance(package.get("name"), str):
                known.add(crate(package["name"]))
        out, unknown = [], []
        for pkg, dep in zip(_list(found.data.get("package")), found.deps):
            if isinstance(pkg, dict) and "source" not in pkg:
                if crate(dep.name) not in known:
                    unknown.append(dep.name)
                continue
            out.append(dep)
        if unknown:
            self.gap(lock.path, MISMATCH_GAP, f"No inspected manifest was found for local crate {_names(unknown)}.")
        return out

    # Lockfile links ----------------------------------------------------------

    def _missing_links(self, lock: ProjectFile, missing: list[str]) -> None:
        if missing:
            self.gap(lock.path, MISMATCH_GAP, f"This lockfile refers to {_names(missing)}, which it does not list.")

    def _cargo_links(self, lock: ProjectFile, found: Declarations) -> None:
        pairs, find = self._cargo_entries(found)
        missing = []
        for pkg, _ in pairs:
            self.ctx.check_time()
            refs = pkg.get("dependencies", [])
            if not isinstance(refs, list):
                missing.append(f"the dependencies of {pkg.get('name')}")
                continue
            missing += [str(ref)[:80] for ref in refs if len(find(ref)) != 1]
        self._missing_links(lock, missing)

    def _poetry_links(self, lock: ProjectFile, found: Declarations) -> None:
        names = {d.name for d in found.deps}
        missing = []
        for pkg in _list(found.data.get("package")):
            self.ctx.check_time()
            refs = _dict(pkg).get("dependencies", {})
            if not isinstance(refs, dict):
                missing.append(f"the dependencies of {_dict(pkg).get('name')}")
                continue
            missing += [name for name in refs if normalize("PyPI", name) not in names]
        self._missing_links(lock, missing)

    def _npm_links(self, lock: ProjectFile, found: Declarations) -> None:
        packages = found.data.get("packages")
        missing: list[str] = []
        if not isinstance(packages, dict):
            self._npm_v1_links(_dict(found.data.get("dependencies")), [], missing)
            self._missing_links(lock, missing)
            return
        root = folder_of(lock.path)
        unknown = []
        rules = self._npm_rules(lock)
        legacy = self._legacy_peers_on(lock)
        for path, info in packages.items():
            self.ctx.check_time()
            info = _dict(info)
            if "node_modules/" not in path:
                folder = root if path == "" else resolve_path(root, path)
                file = self.sibling(folder, "package.json") if folder is not None else None
                manifest = self.read(file) if file else None
                name = info.get("name")
                if manifest is None or (isinstance(name, str) and isinstance(manifest.data.get("name"), str)
                                        and name != manifest.data["name"]):
                    unknown.append(path or "the root project")
            if info.get("link"):
                continue
            peers = _dict(info.get("peerDependenciesMeta"))
            for section in NPM_SECTIONS:
                refs = info.get(section, {})
                if not isinstance(refs, dict):
                    missing.append(f"the {section} of {path or 'the root project'}")
                    continue
                if section == "peerDependencies" and legacy:
                    continue
                for name, spec in refs.items():
                    if section == "peerDependencies" and _dict(peers.get(name)).get("optional") is True:
                        continue
                    target = _npm_resolve(packages, path, name)
                    if target is None:
                        missing.append(name)
                        continue
                    entry = packages[target]
                    if entry.get("link") or not isinstance(spec, str):
                        continue
                    wanted = name
                    if spec.startswith("npm:"):
                        body = spec[4:]
                        cut = body.find("@", 1)
                        wanted = body if cut < 0 else body[:cut]
                    actual = entry.get("name") or name
                    if actual != wanted and not any(
                            r.name == actual and r.kind in (None, section) and isinstance(entry.get("version"), str)
                            and _satisfies(r, entry["version"]) is True for r in rules.get(name, [])):
                        missing.append(wanted)
        if unknown:
            self.gap(lock.path, MISMATCH_GAP, f"No inspected manifest was found for local package {_names(unknown)}.")
        self._missing_links(lock, missing)

    def _npm_v1_links(self, table: dict, outer: list[dict], missing: list[str]) -> None:
        stack = [(table, outer)]
        while stack:
            table, outer = stack.pop()
            scope = [table, *outer]
            for name, info in table.items():
                self.ctx.check_time()
                info = _dict(info)
                inner = _dict(info.get("dependencies"))
                refs = info.get("requires", {})
                if not isinstance(refs, dict):
                    missing.append(f"the dependencies of {name}")
                    continue
                missing += [ref for ref in refs if not any(ref in level for level in (inner, *scope))]
                if inner:
                    stack.append((inner, scope))


def collect_dependencies(ctx: Context, result: CheckResult) -> tuple[list[Dependency], dict[str, ProjectFile]]:
    return _Discovery(ctx, result).run()
