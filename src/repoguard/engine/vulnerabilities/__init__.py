"""Known-vulnerability inspection using local reference data."""

from __future__ import annotations

import ast
import re

from repoguard.engine.model import (
    CheckResult, Context, GapKind, ProjectFile, Severity,
)
from repoguard.engine.vulnerabilities.constraints import overlaps, parse_constraint
from repoguard.engine.vulnerabilities.dependencies import Dependency, crate, normalize
from repoguard.engine.vulnerabilities.discovery import REFERENCE_GAP, collect_dependencies
from repoguard.engine.vulnerabilities.versions import (
    Interval, ecosystem_parser, interpret, is_affected, uncovered, version_key,
)
from repoguard.reference.sources import VULNERABILITIES
from repoguard.reference.store import FRESHNESS_DAYS, DatasetView
from repoguard.report import line_number, make_finding

MAX_REFERENCES = 20


def open_datasets(ctx: Context, result: CheckResult, capability: str,
                  deps: list[Dependency]) -> dict[str, DatasetView]:
    """Load the datasets these dependencies need and report any coverage problems."""
    views: dict[str, DatasetView] = {}
    notices: set[str] = set()
    for ecosystem in dict.fromkeys(d.ecosystem for d in deps):
        ctx.check_time()
        view = ctx.reference.get(capability, ecosystem)
        if view.state == "missing":
            result.gap(None, f"{view.label} is unavailable.", GapKind.UNAVAILABLE)
            continue
        if view.state == "damaged":
            result.gap(None, f"{view.label} is damaged or could not be verified.")
            continue
        views[ecosystem] = view
        if view.state == "outdated":
            result.gap(None, f"{view.label} is {int(view.age_days)} days old, past the "
                             f"{FRESHNESS_DAYS[capability]}-day limit. Matches from it are still shown.",
                       GapKind.UNAVAILABLE)
        if view.unscoped:
            noun = "record" if view.unscoped == 1 else "records"
            result.gap(None, f"{view.label} leaves out {view.unscoped} {noun} whose affected packages "
                             "could not be identified.", GapKind.UNAVAILABLE)
        result.note(f"{view.label} dated {view.provenance['source_timestamp'][:10]}.")
        notices.update(info["notice"] for info in view.provenance["sources"].values())
    for notice in sorted(notices):
        result.note(f"Reference data source: {notice}")
    return views


def _package_names(view: DatasetView, dep: Dependency) -> list[str]:
    if dep.ecosystem == "crates.io" and hasattr(view.packages, "crate_names"):
        return view.packages.crate_names(dep.name)
    return [dep.name]


def package_records(view: DatasetView, dep: Dependency) -> list[dict]:
    return [r for name in _package_names(view, dep) for r in view.packages.get(name, [])]


def fully_checked(view: DatasetView, dep: Dependency) -> bool:
    return view.state == "fresh" and not dep.unverified


def report_exclusions(view: DatasetView, dep: Dependency, result: CheckResult) -> None:
    items = [i for name in _package_names(view, dep) for i in view.excluded_for(name)]
    if not items:
        return
    shown = []
    for item in items[:5]:
        ids = ", ".join([item["id"], *item.get("aliases", [])[:3]])
        shown.append(f"{ids} from {item['source']} ({item['reason'].replace('_', ' ')})")
    more = f" and {len(items) - 5} more" if len(items) > 5 else ""
    result.gap(dep.file, f"{REFERENCE_GAP}: {dep.name} ({dep.ecosystem}) is named in advisories RepoGuard could not verify: "
                         f"{'; '.join(shown)}{more}.", GapKind.UNAVAILABLE)


def note_checked(result: CheckResult, checked: int, total: int, what: str) -> None:
    if total:
        result.note(f"{checked} of {total} identified dependencies were checked against {what}.")


def references(record: dict) -> list[str]:
    return [record["id"], *record.get("aliases", []), *record.get("cwe", [])]


def advisory_details(record: dict) -> str:
    parts = []
    label = record.get("severity")
    parts.append(f"Advisory severity: {label}." if label else "Severity not supplied.")
    for item in record.get("cvss", []):
        if item.get("type") == "CVSS_V4" and isinstance(item.get("score"), str):
            parts.append(f"CVSS v4 vector: {item['score']}.")
    if record.get("advisory_urls"):
        license_ = f" ({record['license']})" if record.get("license") else ""
        parts.append(f"Advisory links{license_}: {' '.join(record['advisory_urls'])}")
    return " ".join(parts)


def version_scope(ecosystem: str, version: str) -> list[Interval] | None:
    scheme = ecosystem_parser(ecosystem)
    key = version_key(scheme, version) if scheme else None
    return None if key is None else [Interval(key, key, True, True)]


def _same_package(record: dict, ecosystem: str, package: str) -> bool:
    if record.get("ecosystem", ecosystem) != ecosystem:
        return False
    name = record.get("package", package)
    if ecosystem == "crates.io" and isinstance(name, str):
        return crate(name) == crate(package)
    return isinstance(name, str) and normalize(ecosystem, name) == normalize(ecosystem, package)


def _alias_covers(record: dict, results: list[tuple[dict, bool | None]], ecosystem: str, package: str,
                  scope: list[Interval] | None) -> bool:
    """Whether a directly aliased advisory covers every version the record may affect within scope."""
    if not _same_package(record, ecosystem, package):
        return False
    own = set(record.get("aliases", []))
    aliases = {r["id"] for r, _ in results
               if r["id"] != record["id"] and (r["id"] in own or record["id"] in r.get("aliases", []))}
    for alias_id in sorted(aliases):
        entries = [(r, hit) for r, hit in results if r["id"] == alias_id]
        if any(hit is None or not _same_package(r, ecosystem, package) for r, hit in entries):
            continue
        rest = uncovered(ecosystem, record, [r for r, _ in entries])
        if rest is None:
            continue
        if not rest or (scope is not None and not any(a.intersect(b) for a in rest for b in scope)):
            return True
    return False


def evaluate(records: list[dict], ecosystem: str, check, package: str | None = None,
             scope: list[Interval] | None = None) -> list[tuple[dict, bool | None]]:
    """Evaluate records for one package, dropping unresolved entries whose alias covers them."""
    results = [(record, check(record)) for record in records]
    if package is None or not any(hit is None for _, hit in results):
        return results
    return [(record, hit) for record, hit in results
            if hit is not None or not interpret(ecosystem, record).unresolved
            or not _alias_covers(record, results, ecosystem, package, scope)]


def match_vulnerabilities(ctx: Context, result: CheckResult) -> None:
    deps, files = collect_dependencies(ctx, result)
    if not deps:
        return
    if ctx.reference is None:
        result.gap(None, ctx.reference_error or "No local vulnerability reference data is available.",
                   GapKind.FAILED if ctx.reference_error else GapKind.UNAVAILABLE)
        return
    views = open_datasets(ctx, result, VULNERABILITIES, deps)
    unpinned = checked = 0
    before = len(result.findings)
    for dep in deps:
        ctx.check_time()
        view = views.get(dep.ecosystem)
        if view is None:
            continue
        gaps = len(result.gaps)
        report_exclusions(view, dep, result)
        records = package_records(view, dep)
        file = files[dep.file]
        if dep.version is None:
            unpinned += 1
            if records:
                _check_constraint(dep, records, file, result)
            checked += len(result.gaps) == gaps and fully_checked(view, dep)
            continue
        detail = f"{dep.name} {dep.version} ({dep.ecosystem})"
        seen: set[str] = set()
        ordered = sorted(records, key=lambda r: r.get("severity") not in {"high", "critical"})
        evaluated = evaluate(ordered, dep.ecosystem, lambda r: is_affected(dep.version, r, dep.ecosystem),
                             dep.name, version_scope(dep.ecosystem, dep.version))
        linked = [r for r, hit in evaluated if hit and r.get("advisory_urls")]
        for record, affected in evaluated:
            if affected is False:
                continue
            refs = references(record)
            if affected is None:
                result.findings.append(make_finding(
                    "vulnerabilities.uncertain_dependency", file, dep.line,
                    f"{detail}. {advisory_details(record)}", references=refs))
                result.gap(dep.file, f"{REFERENCE_GAP}: Could not compare {dep.name} {dep.version} with {record['id']}.",
                           GapKind.UNSUPPORTED)
                continue
            ids = {record["id"], *record.get("aliases", [])}
            if ids & seen:
                seen |= ids
                continue
            seen |= ids
            severity = Severity.HIGH if record.get("severity") in {"high", "critical"} else Severity.CAUTION
            summary = str(record.get("summary", ""))[:200]
            text = f"{detail}: {summary}" if summary else detail
            extra = advisory_details(record)
            for other in linked:
                if other is not record and ids & {other["id"], *other.get("aliases", [])}:
                    license_ = f" ({other['license']})" if other.get("license") else ""
                    extra += f" {other['id']} advisory links{license_}: {' '.join(other['advisory_urls'])}"
            result.findings.append(make_finding(
                "vulnerabilities.known_dependency", file, dep.line,
                f"{text.rstrip('.')}. {extra}", severity=severity, references=refs))
        checked += len(result.gaps) == gaps and fully_checked(view, dep)
    note_checked(result, checked, len(deps), "known vulnerabilities")
    if views and len(result.findings) == before:
        result.note("No known advisory matched these dependencies. This does not prove they are safe.")
    if unpinned:
        result.note(f"{unpinned} dependencies do not pin an exact version, so only their allowed "
                    "version ranges were checked.")
    if any(not d.file.lower().endswith((".lock", "package-lock.json")) for d in deps):
        result.note("Some dependency lists only name direct dependencies; indirect ones were not checked.")


def _check_constraint(dep: Dependency, records: list[dict], file: ProjectFile, result: CheckResult) -> None:
    constraint = parse_constraint(dep.ecosystem, dep.constraint, dep.syntax)
    if constraint is None:
        result.gap(dep.file, f"{REFERENCE_GAP}: {dep.name} has known advisories, but its version requirement "
                             "is missing or could not be read.", GapKind.UNSUPPORTED)
        return
    exposed: dict[str, dict] = {}
    for record, hit in evaluate(records, dep.ecosystem, lambda r: overlaps(constraint, r, dep.ecosystem),
                                dep.name, list(constraint.intervals)):
        if hit is None:
            result.gap(dep.file, f"{REFERENCE_GAP}: Could not compare the {dep.name} requirement with {record['id']}.",
                       GapKind.UNSUPPORTED)
        elif hit:
            exposed.setdefault(record["id"], record)
    if exposed:
        shown = list(exposed.values())[:MAX_REFERENCES]
        details = " ".join(f"{r['id']}: {advisory_details(r)}" for r in shown)
        result.findings.append(make_finding(
            "vulnerabilities.potential_exposure", file, dep.line,
            f"Potential exposure: {dep.name} {dep.constraint} ({dep.ecosystem}) allows versions affected by "
            f"{len(exposed)} known {'advisory' if len(exposed) == 1 else 'advisories'}. {details}",
            references=[r["id"] for r in shown]))


_JS_TLS = re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0")
_DEBUG_CONFIG = re.compile(r"(?im)^\s*['\"]?debug['\"]?\s*[:=]\s*(true|1)\b")


def find_insecure_settings(file: ProjectFile, result: CheckResult) -> None:
    text = file.text
    if file.suffix == ".py":
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return  # reported by the code inspector
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    value = kw.value.value if isinstance(kw.value, ast.Constant) else None
                    if kw.arg == "verify" and value is False:
                        result.findings.append(make_finding(
                            "vulnerabilities.tls_verification_disabled", file, node.lineno, "verify=False"))
                    if kw.arg == "debug" and value is True and getattr(node.func, "attr", "") == "run":
                        result.findings.append(make_finding(
                            "vulnerabilities.debug_enabled", file, node.lineno, "run(debug=True)"))
                name = getattr(node.func, "attr", getattr(node.func, "id", ""))
                if name == "_create_unverified_context":
                    result.findings.append(make_finding(
                        "vulnerabilities.tls_verification_disabled", file, node.lineno, name))
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value is True:
                if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets):
                    result.findings.append(make_finding(
                        "vulnerabilities.debug_enabled", file, node.lineno, "DEBUG = True"))
    elif file.suffix in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}:
        for match in _JS_TLS.finditer(text):
            line = line_number(text, match.start())
            if not text.splitlines()[line - 1].lstrip().startswith(("//", "*", "/*")):
                result.findings.append(make_finding(
                    "vulnerabilities.tls_verification_disabled", file, line, "TLS verification disabled"))
    elif file.suffix in {".json", ".toml", ".ini", ".cfg"} or file.name.startswith(".env"):
        for match in _DEBUG_CONFIG.finditer(text):
            result.findings.append(make_finding(
                "vulnerabilities.debug_enabled", file, line_number(text, match.start()), "debug enabled"))


def inspect(ctx: Context, result: CheckResult) -> None:
    match_vulnerabilities(ctx, result)
    for file in ctx.files:
        ctx.check_time()
        if file.text is not None:
            find_insecure_settings(file, result)
