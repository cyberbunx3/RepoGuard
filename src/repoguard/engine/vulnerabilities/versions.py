"""Version ordering (PEP 440, SemVer) and OSV affected-range evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

MAX_VERSION_LENGTH = 128

_PEP440 = re.compile(r"""
    v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
""", re.VERBOSE | re.IGNORECASE)
_PRE = {"alpha": 0, "a": 0, "beta": 1, "b": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}

_NUM = r"(0|[1-9][0-9]*)"
_SEMVER = re.compile(
    rf"{_NUM}\.{_NUM}\.{_NUM}"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")

ECOSYSTEM_SCHEME = {"PyPI": "pep440", "npm": "semver", "crates.io": "semver"}


@dataclass(frozen=True)
class Pep440:
    epoch: int
    release: tuple[int, ...]
    pre: tuple[int, int] | None
    post: int | None
    dev: int | None
    local: tuple[tuple[int, int, str], ...]

    @property
    def key(self) -> tuple:
        release = self.release
        while release and release[-1] == 0:
            release = release[:-1]
        if self.pre is None and self.post is None and self.dev is not None:
            pre = (-1, 0)
        elif self.pre is None:
            pre = (3, 0)
        else:
            pre = self.pre
        post = (0, 0) if self.post is None else (1, self.post)
        dev = (1, 0) if self.dev is None else (0, self.dev)
        return (self.epoch, release, pre, post, dev, self.local)


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple[tuple[int, int, str], ...] = ()

    @property
    def key(self) -> tuple:
        return (self.major, self.minor, self.patch, (0, self.pre) if self.pre else (1, ()))


def parse_pep440(text: str) -> Pep440 | None:
    if not isinstance(text, str) or len(text) > MAX_VERSION_LENGTH:
        return None
    m = _PEP440.fullmatch(text.strip())
    if not m:
        return None
    pre = (_PRE[m["pre_l"].lower()], int(m["pre_n"] or 0)) if m["pre_l"] else None
    post = int(m["post_n1"]) if m["post_n1"] else (int(m["post_n2"] or 0) if m["post_l"] else None)
    dev = int(m["dev_n"] or 0) if m["dev_l"] else None
    local = tuple((1, int(p), "") if p.isdigit() else (0, 0, p.lower())
                  for p in re.split(r"[-_.]", m["local"])) if m["local"] else ()
    return Pep440(int(m["epoch"] or 0), tuple(int(p) for p in m["release"].split(".")), pre, post, dev, local)


def parse_semver(text: str) -> SemVer | None:
    if not isinstance(text, str) or len(text) > MAX_VERSION_LENGTH:
        return None
    m = _SEMVER.fullmatch(text.strip())
    if not m:
        return None
    pre = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in m[4].split(".")) if m[4] else ()
    return SemVer(int(m[1]), int(m[2]), int(m[3]), pre)


_SHORT_SEMVER = re.compile(rf"{_NUM}(?:\.{_NUM})?")


@lru_cache(maxsize=65536)
def version_key(scheme: str, text: str) -> tuple | None:
    if scheme == "pep440":
        parsed = parse_pep440(text)
    elif scheme in {"semver", "eco-semver"}:
        parsed = parse_semver(text)
        if parsed is None and scheme == "eco-semver" and isinstance(text, str) and len(text) <= MAX_VERSION_LENGTH:
            # OSV's npm and crates.io ecosystem ordering accepts shortened versions such as 1.2.
            m = _SHORT_SEMVER.fullmatch(text.strip())
            if m:
                parsed = SemVer(int(m[1]), int(m[2] or 0), 0)
    else:
        parsed = None
    return parsed.key if parsed else None


def ordering(scheme: str | None) -> str | None:
    return "semver" if scheme == "eco-semver" else scheme


def ecosystem_parser(ecosystem: str) -> str | None:
    scheme = ECOSYSTEM_SCHEME.get(ecosystem)
    return "eco-semver" if scheme == "semver" else scheme


def range_scheme(ecosystem: str, range_type: str) -> str | None:
    if range_type == "SEMVER":
        return "semver"
    if range_type == "ECOSYSTEM":
        return ecosystem_parser(ecosystem)
    return None


@dataclass(frozen=True)
class Interval:
    """A version interval. A None bound is unbounded."""
    low: tuple | None = None
    high: tuple | None = None
    low_in: bool = True
    high_in: bool = False

    def contains(self, key: tuple) -> bool:
        if self.low is not None and (key < self.low or (key == self.low and not self.low_in)):
            return False
        if self.high is not None and (key > self.high or (key == self.high and not self.high_in)):
            return False
        return True

    def intersect(self, other: "Interval") -> "Interval | None":
        low, low_in = self.low, self.low_in
        if other.low is not None and (low is None or other.low > low or (other.low == low and not other.low_in)):
            low, low_in = other.low, other.low_in
        high, high_in = self.high, self.high_in
        if other.high is not None and (high is None or other.high < high or (other.high == high and not other.high_in)):
            high, high_in = other.high, other.high_in
        if low is not None and high is not None and (low > high or (low == high and not (low_in and high_in))):
            return None
        return Interval(low, high, low_in, high_in)


class RangeError(ValueError):
    pass


def range_intervals(ecosystem: str, item: dict) -> tuple[str, list[Interval]]:
    """Translate one OSV SEMVER or ECOSYSTEM range into affected intervals."""
    scheme = range_scheme(ecosystem, item.get("type"))
    events = item.get("events")
    if scheme is None or not isinstance(events, list) or not events:
        raise RangeError("unsupported range")
    timeline: list[tuple[tuple | None, str]] = []
    limits: list[tuple | None] = []
    kinds = set()
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise RangeError("malformed event")
        (kind, value), = event.items()
        if kind not in {"introduced", "fixed", "last_affected", "limit"} or not isinstance(value, str):
            raise RangeError("unknown event")
        kinds.add(kind)
        if kind == "introduced" and value == "0":
            timeline.append((None, kind))
            continue
        if kind == "limit" and value == "*":
            limits.append(None)
            continue
        key = version_key(scheme, value)
        if key is None:
            raise RangeError("unreadable version")
        if kind == "limit":
            limits.append(key)
        else:
            timeline.append((key, kind))
    if "introduced" not in kinds or {"fixed", "last_affected"} <= kinds:
        raise RangeError("ambiguous events")
    # Stable sort keeps the record's own order for events at the same version.
    timeline.sort(key=lambda e: (e[0] is not None, e[0] or ()))
    intervals: list[Interval] = []
    start: tuple | None = None
    open_ = False
    previous: tuple[tuple | None, str] | None = None
    for key, kind in timeline:
        if previous and key == previous[0] and kind == previous[1]:
            raise RangeError("conflicting events")
        if previous and key == previous[0] and previous[1] == "last_affected":
            raise RangeError("conflicting events")
        previous = (key, kind)
        if kind == "introduced":
            if open_:
                raise RangeError("repeated introduction")
            start, open_ = key, True
        else:
            if not open_:
                raise RangeError("fix before introduction")
            if not (kind == "fixed" and key == start):
                intervals.append(Interval(start, key, True, kind == "last_affected"))
            open_ = False
    if open_:
        intervals.append(Interval(start))
    if limits and None not in limits:
        cap = Interval(None, max(limits))
        intervals = [i for i in (iv.intersect(cap) for iv in intervals) if i]
    return scheme, intervals


@dataclass
class Affected:
    """Interpreted affected versions for one record entry."""
    exact: list[tuple]
    ranges: list[tuple[str, list[Interval]]]
    unresolved: bool


_LEGACY = re.compile(r"[A-Za-z0-9._:+-]+")


def _legacy_pypi(value) -> bool:
    """A single pre-PEP 440 release string, which OSV orders before every PEP 440 version."""
    return isinstance(value, str) and len(value) <= MAX_VERSION_LENGTH and bool(_LEGACY.fullmatch(value))


def _legacy_enumerated(ecosystem: str, record: dict, legacy: list, exact: list, ranges: list) -> bool:
    """Whether unreadable listed versions are only legacy releases enumerated from the ranges.

    OSV matches listed versions exactly and sorts non-PEP 440 PyPI releases before all others,
    so a range introduced at "0" already includes them. This holds only when every range is a
    readable ECOSYSTEM range, one starts at "0", and every readable listed version lies inside
    those ranges. GIT ranges can add repository tags to the list, so they rule this out.
    """
    if ecosystem != "PyPI" or not ranges or not all(_legacy_pypi(v) for v in legacy):
        return False
    if any(item.get("type") != "ECOSYSTEM" for item in record.get("ranges") or []):
        return False
    intervals = [iv for _, ivs in ranges for iv in ivs]
    if not any(iv.low is None for iv in intervals):
        return False
    return all(any(iv.contains(key) for iv in intervals) for key in exact)


def interpret(ecosystem: str, record: dict) -> Affected:
    scheme = ecosystem_parser(ecosystem)
    versions = record.get("versions") or []
    exact, unreadable, unresolved = [], [], scheme is None
    for value in versions:
        key = version_key(scheme, value) if scheme else None
        if key is None:
            unreadable.append(value)
        else:
            exact.append(key)
    ranges = []
    for item in record.get("ranges") or []:
        if item.get("type") == "GIT":
            continue  # commit ranges only matter when no version data exists
        try:
            ranges.append(range_intervals(ecosystem, item))
        except RangeError:
            unresolved = True
    if unreadable and (unresolved or not _legacy_enumerated(ecosystem, record, unreadable, exact, ranges)):
        unresolved = True
    if not versions and not ranges:
        unresolved = True
    return Affected(exact, ranges, unresolved)


def is_affected(version: str, record: dict, ecosystem: str | None = None) -> bool | None:
    """True or False when decidable, None when the record cannot be fully interpreted."""
    ecosystem = ecosystem or record.get("ecosystem", "")
    versions = record.get("versions") or []
    if version in versions:
        return True
    scheme = ecosystem_parser(ecosystem)
    affected = interpret(ecosystem, record)
    unresolved = affected.unresolved
    if versions and scheme:
        current = version_key(scheme, version)
        if current is None:
            unresolved = True
        elif current in affected.exact:
            return True
    for range_kind, intervals in affected.ranges:
        current = version_key(range_kind, version)
        if current is None:
            unresolved = True
        elif any(iv.contains(current) for iv in intervals):
            return True
    return None if unresolved else False


def covers_all(record: dict, ecosystem: str) -> bool:
    affected = interpret(ecosystem, record)
    return any(iv.low is None and iv.high is None for _, ivs in affected.ranges for iv in ivs)


def _low(iv: Interval) -> tuple:
    return (iv.low is not None, iv.low or (), not iv.low_in)


def _union(intervals: list[Interval]) -> list[Interval]:
    merged: list[Interval] = []
    for iv in sorted(intervals, key=_low):
        if merged:
            last = merged[-1]
            if last.high is None:
                continue
            if iv.low is None or iv.low < last.high or (iv.low == last.high and (iv.low_in or last.high_in)):
                if iv.high is None or iv.high > last.high or (iv.high == last.high and iv.high_in):
                    merged[-1] = Interval(last.low, iv.high, last.low_in, iv.high_in)
                continue
        merged.append(iv)
    return merged


def _subtract(iv: Interval, covered: list[Interval]) -> list[Interval]:
    pieces = [iv]
    for cut in covered:
        rest = []
        for piece in pieces:
            if piece.intersect(cut) is None:
                rest.append(piece)
                continue
            if cut.low is not None and (left := piece.intersect(Interval(None, cut.low, True, not cut.low_in))):
                rest.append(left)
            if cut.high is not None and (right := piece.intersect(Interval(cut.high, None, not cut.high_in))):
                rest.append(right)
        pieces = rest
    return pieces


def _point(key: tuple) -> Interval:
    return Interval(key, key, True, True)


def _possible_intervals(ecosystem: str, item: dict) -> list[Interval] | None:
    """Every version a range could affect, or None when that cannot be bounded."""
    scheme = range_scheme(ecosystem, item.get("type"))
    if scheme is None or ordering(scheme) != ECOSYSTEM_SCHEME.get(ecosystem):
        return None
    try:
        return range_intervals(ecosystem, item)[1]
    except RangeError:
        pass
    events = item.get("events")
    if not isinstance(events, list) or not events:
        return None
    parsed: list[tuple[str, tuple | None]] = []
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            return None
        (kind, value), = event.items()
        if kind not in {"introduced", "fixed", "last_affected"} or not isinstance(value, str):
            return None
        key = None if kind == "introduced" and value == "0" else version_key(scheme, value)
        if key is None and not (kind == "introduced" and value == "0"):
            return None
        parsed.append((kind, key))
    starts = [k for kind, k in parsed if kind == "introduced"]
    ends = [(kind, k) for kind, k in parsed if kind != "introduced"]
    if not starts or not ends:
        return None
    first = min(starts, key=lambda k: (k is not None, k or ()))
    if first is not None and any(k < first for _, k in ends):
        return None
    last = max(k for _, k in ends)
    last_in = any(kind == "last_affected" and k == last for kind, k in ends)
    if any(k is not None and k >= last for k in starts):
        return [Interval(first)]
    if len(set(starts)) == 1:
        return [Interval(first, last, True, last_in)]
    pairs = list(zip(parsed[::2], parsed[1::2]))
    if len(parsed) % 2 == 0 and all(
            a[0] == "introduced" and b[0] != "introduced" and (a[1] is None or b[1] >= a[1]) for a, b in pairs):
        out = [Interval(a[1], b[1], True, b[0] == "last_affected") for a, b in pairs
               if not (b[0] == "fixed" and b[1] == a[1])]
        # Also include OSV's own timeline reading.
        timeline = sorted(parsed, key=lambda e: (e[1] is not None, e[1] or (), e[0] != "introduced"))
        start, open_ = None, False
        for kind, key in timeline:
            if kind == "introduced":
                if not open_:
                    start, open_ = key, True
            elif open_:
                if kind == "last_affected" or key != start:
                    out.append(Interval(start, key, True, kind == "last_affected"))
                open_ = False
        if open_:
            out.append(Interval(start))
        return out
    return [Interval(first, last, True, last_in)]


def uncovered(ecosystem: str, record: dict, alias: list[dict]) -> list[Interval] | None:
    """Versions the record may affect that the alias entries do not cover.

    An empty list means full coverage. None means coverage cannot be established.
    """
    scheme = ecosystem_parser(ecosystem)
    if scheme is None or not alias:
        return None
    covered: list[Interval] = []
    listed: set[str] = set()
    for entry in alias:
        affected = interpret(ecosystem, entry)
        if affected.unresolved or any(ordering(s) != ECOSYSTEM_SCHEME[ecosystem] for s, _ in affected.ranges):
            return None
        covered += [iv for _, ivs in affected.ranges for iv in ivs]
        covered += [_point(key) for key in affected.exact]
        listed.update(entry.get("versions") or [])
    covered = _union(covered)
    versions, ranges = record.get("versions") or [], record.get("ranges") or []
    if not versions and not ranges:
        return None
    wanted: list[Interval] = []
    for item in ranges:
        possible = _possible_intervals(ecosystem, item)
        if possible is None:
            return None
        wanted += possible
    # Legacy PyPI releases sort first, so an interval starting at "0" already includes them.
    legacy_inside = ecosystem == "PyPI" and any(iv.low is None for iv in wanted) and all(
        item.get("type") == "ECOSYSTEM" for item in ranges)
    for value in versions:
        key = version_key(scheme, value)
        if key is not None:
            wanted.append(_point(key))
        elif value not in listed and not (legacy_inside and _legacy_pypi(value)):
            return None
    return [piece for iv in _union(wanted) for piece in _subtract(iv, covered)]
