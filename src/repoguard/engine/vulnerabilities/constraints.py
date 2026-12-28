"""Ecosystem-specific dependency constraint parsing and overlap checks.

Each ecosystem has its own parser. The result is a union of intervals in that
ecosystem's version ordering. Where a package manager would normally skip
prereleases, the intervals keep them so possible exposure is not missed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from repoguard.engine.vulnerabilities.versions import (
    ECOSYSTEM_SCHEME, Interval, Pep440, SemVer, interpret, ordering, parse_pep440, parse_semver,
)

MAX_CONSTRAINT_LENGTH = 256


class ConstraintError(ValueError):
    pass


@dataclass(frozen=True)
class Constraint:
    scheme: str
    intervals: tuple[Interval, ...]


def _and(current: list[Interval], allowed: list[Interval]) -> list[Interval]:
    return [hit for a in current for b in allowed if (hit := a.intersect(b))]


def _without(excluded: Interval) -> list[Interval]:
    return [Interval(None, excluded.low, True, not excluded.low_in),
            Interval(excluded.high, None, not excluded.high_in)]


# PEP 440 -------------------------------------------------------------------

_PEP_SPEC = re.compile(r"(~=|===|==|!=|<=|>=|<|>)\s*([^\s,]+)")


def _pep_floor(epoch: int, release: tuple[int, ...]) -> tuple:
    """The lowest version sharing this release prefix (its .dev0)."""
    return Pep440(epoch, release, None, None, 0, ()).key


def _pep_next(release: tuple[int, ...]) -> tuple[int, ...]:
    return (*release[:-1], release[-1] + 1)


def _pep_same(v: Pep440) -> Interval:
    """==v also admits local variants of v."""
    key = v.key
    if v.local:
        return Interval(key, key, True, True)
    return Interval(key, (*key[:5], ((2, 0, ""),)), True, False)


def _pep_clause(op: str, text: str) -> list[Interval]:
    if text.endswith(".*"):
        if op not in {"==", "!="}:
            raise ConstraintError("wildcard not allowed")
        v = parse_pep440(text[:-2])
        if v is None or v.pre or v.post is not None or v.dev is not None or v.local:
            raise ConstraintError("bad wildcard")
        span = Interval(_pep_floor(v.epoch, v.release), _pep_floor(v.epoch, _pep_next(v.release)))
        return [span] if op == "==" else _without(span)
    v = parse_pep440(text)
    if v is None:
        raise ConstraintError("bad version")
    key = v.key
    if v.local and op not in {"==", "!=", "==="}:
        raise ConstraintError("local version not allowed")
    if op == "===":
        return [Interval(key, key, True, True)]
    if op == "==":
        return [_pep_same(v)]
    if op == "!=":
        return _without(_pep_same(v))
    if op == ">=":
        return [Interval(key)]
    if op == ">":
        return [Interval(_pep_same(v).high, None, True)]
    if op == "<=":
        return [Interval(None, _pep_same(v).high)]
    if op == "<":
        return [Interval(None, key)]
    if len(v.release) < 2:
        raise ConstraintError("compatible release needs two parts")
    return [Interval(key, _pep_floor(v.epoch, _pep_next(v.release[:-1])))]


def parse_pep440_constraint(text: str) -> Constraint:
    text = text.strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    current = [Interval()]
    for part in text.split(","):
        m = _PEP_SPEC.fullmatch(part.strip())
        if not m:
            raise ConstraintError("bad PEP 440 specifier")
        current = _and(current, _pep_clause(m[1], m[2]))
    return Constraint("pep440", tuple(current))


# Poetry --------------------------------------------------------------------

_POETRY_SPEC = re.compile(r"(~=|==|!=|<=|>=|<|>|=|\^|~)?\s*([^\s,|]+)")


def _poetry_bound(v: Pep440, parts: int) -> tuple:
    release = (v.release + (0, 0, 0))[:parts]
    return _pep_floor(v.epoch, _pep_next(release))


def _poetry_clause(op: str, text: str) -> list[Interval]:
    if not op and text == "*":
        return [Interval()]
    if not op and text.endswith(".*"):
        return _pep_clause("==", text)
    if op in {"^", "~"}:
        v = parse_pep440(text)
        if v is None or v.local:
            raise ConstraintError("bad Poetry version")
        if op == "~":
            parts = 1 if len(v.release) == 1 else 2
        else:
            parts = min(len(v.release), 3)
            for i, n in enumerate(v.release[:parts]):
                if n:
                    parts = i + 1
                    break
        return [Interval(v.key, _poetry_bound(v, parts))]
    return _pep_clause("==" if op in {"", "="} else op, text)


def parse_poetry_constraint(text: str) -> Constraint:
    intervals: list[Interval] = []
    for alternative in re.split(r"\s*\|\|?\s*", text.strip()):
        current = [Interval()]
        alternative = alternative.rstrip(",").rstrip()
        for part in re.split(r"(?<!^)(?<![\^~=>< ,]) *(?<!-)[, ](?!-) *(?!,|$)", alternative):
            m = _POETRY_SPEC.fullmatch(part.strip())
            if not m:
                raise ConstraintError("bad Poetry constraint")
            current = _and(current, _poetry_clause(m[1] or "", m[2]))
        intervals.extend(current)
    return Constraint("pep440", tuple(intervals))


# Shared SemVer interval helpers ---------------------------------------------

def _sv(major: int, minor: int = 0, patch: int = 0) -> tuple:
    """The lowest version of a release triple, including its prereleases."""
    return SemVer(major, minor, patch, ((0, 0, ""),)).key


def _exact(v: SemVer) -> Interval:
    return Interval(v.key, v.key, True, True)


_PARTIAL = re.compile(r"(\*|[xX]|0|[1-9][0-9]*)(?:\.(\*|[xX]|0|[1-9][0-9]*))?(?:\.(\*|[xX]|0|[1-9][0-9]*))?"
                      r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?")


def _partial(text: str) -> tuple[tuple[int, ...], SemVer | None]:
    m = _PARTIAL.fullmatch(text)
    if not m or len(text) > 128:
        raise ConstraintError("bad version")
    nums: list[int] = []
    wild = False
    for part in m.group(1, 2, 3):
        if part is None or part in {"*", "x", "X"}:
            wild = True
        elif wild:
            raise ConstraintError("number after wildcard")
        else:
            nums.append(int(part))
    full = None
    if len(nums) == 3:
        full = parse_semver(text)
        if full is None:
            raise ConstraintError("bad version")
    elif m[4] or m[5]:
        raise ConstraintError("prerelease on partial version")
    return tuple(nums), full


def _floor(nums: tuple[int, ...], full: SemVer | None) -> tuple | None:
    if full:
        return full.key
    return _sv(*nums) if nums else None


def _ceiling(nums: tuple[int, ...]) -> tuple | None:
    return _sv(*nums[:-1], nums[-1] + 1) if nums else None


def _caret(nums: tuple[int, ...], full: SemVer | None) -> Interval:
    if not nums:
        return Interval()
    for i, n in enumerate(nums):
        if n or i == len(nums) - 1:
            return Interval(_floor(nums, full), _ceiling(nums[:i + 1]))
    raise ConstraintError("bad caret")


def _tilde(nums: tuple[int, ...], full: SemVer | None) -> Interval:
    return Interval(_floor(nums, full), _ceiling(nums[:2]))


def _compare(op: str, nums: tuple[int, ...], full: SemVer | None) -> Interval | None:
    if not nums:
        return None if op in {"<", ">"} else Interval()
    low, high = _floor(nums, full), _ceiling(nums)
    if op == ">=":
        return Interval(low)
    if op == ">":
        return Interval(low, None, False) if full else Interval(high)
    if op == "<":
        return Interval(None, low)
    if op == "<=":
        return Interval(None, low, True, True) if full else Interval(None, high)
    return _exact(full) if full else Interval(low, high)


# npm -----------------------------------------------------------------------

_NPM_OP = re.compile(r"(~>|>=|<=|>|<|=|\^|~)?\s*v?([0-9xX*][^\s]*)")


def _npm_set(text: str) -> list[Interval]:
    text = text.strip()
    if text in {"", "*", "x", "X"}:
        return [Interval()]
    hyphen = re.fullmatch(r"v?(\S+)\s+-\s+v?(\S+)", text)
    if hyphen:
        a, af = _partial(hyphen[1])
        b, bf = _partial(hyphen[2])
        upper = Interval(None, bf.key, True, True) if bf else Interval(None, _ceiling(b))
        return _and([Interval(_floor(a, af))], [upper])
    current = [Interval()]
    pos = 0
    while pos < len(text):
        m = _NPM_OP.match(text, pos)
        if not m:
            raise ConstraintError("bad npm requirement")
        op, version = m[1] or "", m[2]
        nums, full = _partial(version)
        if op == "^":
            span = _caret(nums, full)
        elif op in {"~", "~>"}:
            span = _tilde(nums, full)
        else:
            span = _compare(op, nums, full)
        current = _and(current, [span] if span else [])
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return current


def parse_npm_constraint(text: str) -> Constraint:
    intervals: list[Interval] = []
    for part in text.split("||"):
        intervals.extend(_npm_set(part))
    return Constraint("semver", tuple(intervals))


# Cargo ---------------------------------------------------------------------

_CARGO_OP = re.compile(r"(>=|<=|>|<|=|\^|~)?\s*([0-9*][^\s,]*)")


def parse_cargo_constraint(text: str) -> Constraint:
    current = [Interval()]
    parts = text.strip().split(",")
    for part in parts:
        m = _CARGO_OP.fullmatch(part.strip())
        if not m:
            raise ConstraintError("bad Cargo requirement")
        op, version = m[1] or "", m[2]
        if re.search(r"[xX]", version.split("-")[0].split("+")[0]):
            raise ConstraintError("Cargo wildcards use *")
        nums, full = _partial(version)
        wildcard = "*" in version
        if wildcard:
            if op or len(parts) > 1 and not nums:
                raise ConstraintError("bad Cargo wildcard")
            span = Interval(_floor(nums, full), _ceiling(nums))
        elif op in {"", "^"}:
            span = _caret(nums, full)
        elif op == "~":
            span = _tilde(nums, full)
        else:
            span = _compare(op, nums, full)
        current = _and(current, [span] if span else [])
    return Constraint("semver", tuple(current))


PARSERS = {"PyPI": parse_pep440_constraint, "npm": parse_npm_constraint, "crates.io": parse_cargo_constraint}


def parse_constraint(ecosystem: str, text: str | None, syntax: str | None = None) -> Constraint | None:
    parser = PARSERS.get(ecosystem)
    if syntax == "poetry":
        parser = parse_poetry_constraint if ecosystem == "PyPI" else None
    elif syntax is not None:
        return None
    if parser is None or not isinstance(text, str) or not text.strip() or len(text) > MAX_CONSTRAINT_LENGTH:
        return None
    try:
        return parser(text)
    except (ConstraintError, ValueError):
        return None


def overlaps(constraint: Constraint, record: dict, ecosystem: str) -> bool | None:
    """Whether any version allowed by the constraint is affected by the record."""
    if constraint.scheme != ECOSYSTEM_SCHEME.get(ecosystem):
        return None
    affected = interpret(ecosystem, record)
    unresolved = affected.unresolved
    if any(iv.contains(key) for key in affected.exact for iv in constraint.intervals):
        return True
    for scheme, intervals in affected.ranges:
        if ordering(scheme) != constraint.scheme:
            unresolved = True
        elif _and(list(constraint.intervals), intervals):
            return True
    return None if unresolved else False
