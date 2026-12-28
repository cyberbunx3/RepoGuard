import json
import unittest

from helpers import FIXTURES, FolderCase, rules
from repoguard.engine.model import Outcome
from repoguard.engine.runner import run_inspection
from repoguard.engine.vulnerabilities import evaluate, version_scope
from repoguard.engine.vulnerabilities.constraints import overlaps, parse_constraint
from repoguard.engine.vulnerabilities.versions import interpret, is_affected, uncovered, version_key
from test_unresolved import adv
from test_versions import rng


def eco(*events):
    return rng("ECOSYSTEM", *events)


def span(low, high):
    return eco(("introduced", low), ("fixed", high))


def doubled(*pairs):
    """Repeated introduced/fixed pairs, which the strict range reader rejects."""
    events = [e for low, high in (*pairs, pairs[0]) for e in (("introduced", low), ("fixed", high))]
    return eco(*events)


def alias(ranges, **extra):
    return adv("GHSA-a-1", "lib", ranges=ranges, aliases=["PYSEC-a-1"], **extra)


def dup(ranges, **extra):
    return adv("PYSEC-a-1", "lib", ranges=ranges, aliases=["GHSA-a-1"], **extra)


class AliasCoverageTests(unittest.TestCase):
    def kept(self, records, version, package="lib", ecosystem="PyPI"):
        result = evaluate(records, ecosystem, lambda r: is_affected(version, r, ecosystem),
                          package, version_scope(ecosystem, version))
        return [r["id"] for r, hit in result if hit is None]

    def test_complete_coverage(self):
        cases = [
            ([alias([span("0", "2.0")])], dup([doubled(("0", "1.0"), ("1.5", "2.0"))])),
            ([alias([span("0", "2.0")])], dup([eco(("introduced", "0"), ("last_affected", "1.0"),
                                                    ("last_affected", "1.9"))])),
            ([alias([span("0", "2.11.7")]), alias([span("2.12", "2.12.4")])],
             dup([eco(("introduced", "2.11"), ("fixed", "2.11.7"), ("introduced", "0"), ("fixed", "2.11.6"),
                      ("introduced", "2.12"), ("fixed", "2.12.4"))])),
            ([alias([span("0", "1.0")]), alias([span("1.0", "2.0")])], dup([doubled(("0", "2.0"))])),
            ([alias([span("0", "2.0")])], dup([doubled(("0", "2.0"))], versions=["1.0", "0.1-bulbasaur"])),
        ]
        for good, bad in cases:
            self.assertTrue(interpret("PyPI", bad).unresolved)
            self.assertEqual(uncovered("PyPI", bad, good), [])
            self.assertEqual(self.kept([*good, bad], "9.0"), [])

    def test_partial_coverage_preserves_uncovered_versions(self):
        good = alias([span("1.0", "2.0")])
        bad = dup([doubled(("0", "3.0"))])
        rest = uncovered("PyPI", bad, [good])
        self.assertEqual(len(rest), 2)
        for version in ("0.5", "2.0", "2.5"):
            self.assertEqual(self.kept([good, bad], version), ["PYSEC-a-1"], version)
        for version in ("1.5", "3.0", "4.0"):
            self.assertEqual(self.kept([good, bad], version), [], version)

    def test_listed_versions_outside_alias_are_preserved(self):
        good = alias([span("0", "2.0")])
        bad = dup([doubled(("0", "2.0"))], versions=["1.0", "5.0"])
        self.assertEqual([iv.low for iv in uncovered("PyPI", bad, [good])], [version_key("pep440", "5.0")])
        legacy = dup([doubled(("0", "2.0"))], versions=["0.1-bulbasaur"])
        self.assertEqual(self.kept([alias([span("1.0", "2.0")]), legacy], "0.5"), ["PYSEC-a-1"])

    def test_event_kinds_are_compared(self):
        good = alias([span("0", "2.0")])
        inclusive = dup([eco(("introduced", "0"), ("last_affected", "1.0"), ("last_affected", "2.0"))])
        self.assertEqual(self.kept([good, inclusive], "2.0"), ["PYSEC-a-1"])
        self.assertEqual(self.kept([good, inclusive], "2.1"), [])
        limited = alias([eco(("introduced", "0"), ("limit", "1.5"))])
        self.assertEqual(self.kept([limited, dup([doubled(("0", "2.0"))])], "1.7"), ["PYSEC-a-1"])
        open_ended = dup([eco(("introduced", "0"), ("fixed", "1.0"), ("introduced", "3.0"),
                              ("introduced", "3.0"))])
        self.assertEqual(self.kept([good, open_ended], "9.0"), ["PYSEC-a-1"])
        exact_only = adv("GHSA-a-1", "lib", versions=["1.0"], aliases=["PYSEC-a-1"])
        self.assertEqual(self.kept([exact_only, dup([doubled(("0", "2.0"))])], "1.5"), ["PYSEC-a-1"])

    def test_uncertain_coverage_stays_incomplete(self):
        good = alias([span("0", "2.0")])
        cases = [
            adv("PYSEC-a-1", "lib", aliases=["GHSA-a-1"]),
            dup([rng("GIT", ("introduced", "0"))]),
            dup([rng("GIT", ("introduced", "0")), span("0", "2.0")], versions=["1.0", "release-1.0"]),
            dup([eco(("introduced", "0"), ("last_affected", "1.0-NA"))]),
            dup([rng("OTHER", ("introduced", "0"))]),
            dup([rng("SEMVER", ("introduced", "0"), ("fixed", "1.0.0")), doubled(("0", "1.0"))]),
            dup([span("1.0", "2.0")], versions=["1.0", "nightly"]),
            dup([eco(("introduced", "1.0"), ("fixed", "0.5"))]),
            dup([eco(("introduced", "0"), ("fixed", "1.0"), ("fixed", "1.0"), ("limit", "2.0"))]),
        ]
        for bad in cases:
            self.assertIsNone(uncovered("PyPI", bad, [good]), bad)
            self.assertEqual(self.kept([good, bad], "9.0"), ["PYSEC-a-1"], bad)

    def test_identity_is_required(self):
        bad = dup([doubled(("0", "2.0"))])
        good = alias([span("0", "2.0")])
        self.assertEqual(self.kept([{**good, "package": "other"}, bad], "9.0"), ["PYSEC-a-1"])
        self.assertEqual(self.kept([{**good, "ecosystem": "npm"}, bad], "9.0"), ["PYSEC-a-1"])
        self.assertEqual(self.kept([good, {**bad, "package": "other"}], "9.0"), ["PYSEC-a-1"])
        self.assertEqual(self.kept([{**good, "package": "LIB"}, bad], "9.0"), [])
        shared = {**good, "aliases": ["CVE-1"], "related": ["PYSEC-a-1"], "upstream": ["PYSEC-a-1"]}
        self.assertEqual(self.kept([shared, {**bad, "aliases": ["CVE-1"]}], "9.0"), ["PYSEC-a-1"])
        self.assertEqual(self.kept([{**good, "aliases": []}, bad], "9.0"), [])
        result = evaluate([good, bad], "PyPI", lambda r: is_affected("9.0", r, "PyPI"))
        self.assertIn(("PYSEC-a-1", None), [(r["id"], hit) for r, hit in result])

    def test_every_alias_entry_must_be_resolved(self):
        broken = alias([eco(("introduced", "0"), ("fixed", "x"))])
        bad = dup([doubled(("0", "2.0"))])
        self.assertIn("PYSEC-a-1", self.kept([alias([span("0", "2.0")]), broken, bad], "9.0"))

    def test_unreadable_dependency_and_constraints(self):
        good, bad = alias([span("1.0", "2.0")]), dup([doubled(("0", "3.0"))])
        self.assertIn("PYSEC-a-1", self.kept([good, bad], "nightly"))
        for text, expected in ((">=3.0", []), (">=2.5", ["PYSEC-a-1"]), ("<1.0", ["PYSEC-a-1"])):
            constraint = parse_constraint("PyPI", text)
            result = evaluate([good, bad], "PyPI", lambda r: overlaps(constraint, r, "PyPI"), "lib",
                              list(constraint.intervals))
            self.assertEqual([r["id"] for r, hit in result if hit is None], expected, text)

    def test_semver_alias_coverage(self):
        def rec(id_, other, events):
            return {"id": id_, "package": "web", "aliases": [other], "ranges": [rng("SEMVER", *events)]}
        good = rec("GHSA-w-1", "GHSA-w-2", [("introduced", "0"), ("fixed", "2.0.0")])
        bad = rec("GHSA-w-2", "GHSA-w-1", [("introduced", "0"), ("last_affected", "1.0.0"),
                                            ("last_affected", "1.5.0")])
        self.assertEqual(self.kept([good, bad], "3.0.0", "web", "npm"), [])
        bad["ranges"] = [rng("SEMVER", ("introduced", "0"), ("last_affected", "1.0.0"), ("last_affected", "2.5.0"))]
        self.assertEqual(self.kept([good, bad], "2.2.0", "web", "npm"), ["GHSA-w-2"])


class LegacyVersionTests(unittest.TestCase):
    def record(self, versions, ranges):
        return {"id": "GHSA-l-1", "versions": versions, "ranges": ranges}

    def test_enumerated_legacy_releases_match_exactly(self):
        cases = [
            (["2.0.1rc2-git", "0.8", "3.9"], span("0", "3.10.0"), "3.9", "3.10.0"),
            (["0.1-bulbasaur", "0.9-doduo", "1.17.5"], span("0", "1.17.6"), "1.17.5", "1.17.6"),
            (["3.0.0b3-"], span("0", "2.1.1"), "2.1.0", "2.1.1"),
            (["2013-01-21T20:33:09+0100", "2019.1"], span("0", "2019.11.09"), "2019.1", "2020.1"),
            (["trunk", "1.0"], eco(("introduced", "0"), ("last_affected", "1.0")), "1.0", "1.1"),
        ]
        for versions, item, hit, miss in cases:
            record = self.record(versions, [item])
            self.assertFalse(interpret("PyPI", record).unresolved, versions)
            self.assertTrue(is_affected(versions[0], record, "PyPI"))
            self.assertTrue(is_affected(hit, record, "PyPI"))
            self.assertIs(is_affected(miss, record, "PyPI"), False)
            self.assertIsNone(is_affected(versions[0] + "-other", record, "PyPI"))
            self.assertTrue(overlaps(parse_constraint("PyPI", f"<{miss}"), record, "PyPI"))
            self.assertIs(overlaps(parse_constraint("PyPI", f">={miss}"), record, "PyPI"), False)

    def test_other_unreadable_versions_stay_incomplete(self):
        good = span("0", "2.0")
        cases = [
            self.record(["1.0", "2.0.1rc2-git"], [span("1.0", "2.0")]),
            self.record(["1.0", "2.0.1rc2-git"], [span("0.0", "2.0")]),
            self.record(["2.0.1rc2-git"], []),
            self.record(["1.0", "2.0.1rc2-git"], [rng("GIT", ("introduced", "0")), good]),
            self.record(["1.0", "3.0", "2.0.1rc2-git"], [good]),
            self.record(["1.0", "2.0.1rc2-git"], [good, eco(("introduced", "3.0"), ("fixed", "x"))]),
            self.record(["1.0", "2.0.1rc2-git"], [rng("SEMVER", ("introduced", "0"), ("fixed", "2.0.0"))]),
            self.record(["1.0", "1.0, 3.0"], [good]),
            self.record(["1.0", ">=3.0"], [good]),
            self.record(["1.0", ""], [good]),
            self.record(["1.0", "1." * 70 + "0"], [good]),
        ]
        for record in cases:
            self.assertTrue(interpret("PyPI", record).unresolved, record)
            self.assertIsNone(is_affected("9.0", record, "PyPI"), record)
        npm = self.record(["1.0.0", "nightly"], [span("0", "2.0.0")])
        self.assertTrue(interpret("npm", npm).unresolved)


class CoverageScanTests(FolderCase):
    def scan(self, requirement, records, malicious=None):
        data = json.loads((FIXTURES / "reference.json").read_text())
        data["vulnerabilities"] = records
        if malicious:
            data["malicious_packages"] = malicious
        self.write("requirements.txt", requirement + "\n")
        return run_inspection(self.project, self.reference(data))

    def test_scan_outcomes(self):
        full = [alias([span("0", "2.0")]), dup([doubled(("0", "2.0"))])]
        self.assertEqual(self.scan("lib==3.0", full).outcome, Outcome.NO_KNOWN_ISSUES)
        self.assertEqual(self.scan("lib>=2.0", full).outcome, Outcome.NO_KNOWN_ISSUES)
        self.assertEqual(rules(self.scan("lib==1.0", full)), {"vulnerabilities.known_dependency"})
        partial = [alias([span("0", "2.0")]), dup([doubled(("0", "3.0"))])]
        report = self.scan("lib==2.5", partial)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(rules(report), {"vulnerabilities.uncertain_dependency"})
        self.assertEqual(self.scan("lib>=2.5", partial).outcome, Outcome.INCOMPLETE)
        self.assertEqual(self.scan("lib==3.0", partial).outcome, Outcome.NO_KNOWN_ISSUES)
        legacy = [adv("GHSA-n-1", "nltk", versions=["2.0.1rc2-git", "3.0"], ranges=[span("0", "3.10.0")])]
        self.assertEqual(self.scan("nltk==3.10.0", legacy).outcome, Outcome.NO_KNOWN_ISSUES)
        self.assertEqual(rules(self.scan("nltk==3.0", legacy)), {"vulnerabilities.known_dependency"})
        self.assertEqual(rules(self.scan("nltk==2.0.1rc2-git", legacy)), {"vulnerabilities.known_dependency"})

    def test_malicious_alias_coverage(self):
        records = [adv("MAL-1", "lib", ranges=[span("0", "2.0")], aliases=["MAL-2"]),
                   adv("MAL-2", "lib", ranges=[doubled(("0", "3.0"))], aliases=["MAL-1"])]
        self.assertEqual(self.scan("lib==2.5", [], records).outcome, Outcome.INCOMPLETE)
        self.assertEqual(self.scan("lib>=2.5", [], records).outcome, Outcome.INCOMPLETE)
        self.assertEqual(self.scan("lib==3.0", [], records).outcome, Outcome.NO_KNOWN_ISSUES)
