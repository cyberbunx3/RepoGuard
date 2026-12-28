import unittest

import helpers  # noqa: F401
from repoguard.engine.vulnerabilities.constraints import overlaps, parse_constraint
from repoguard.engine.vulnerabilities.versions import is_affected, version_key


def rng(kind, *events):
    return {"type": kind, "events": [dict([e]) for e in events]}


def allows(ecosystem, text, version):
    c = parse_constraint(ecosystem, text)
    assert c is not None, text
    return any(iv.contains(version_key(c.scheme, version)) for iv in c.intervals)


class OrderingTests(unittest.TestCase):
    def assertOrdered(self, scheme, versions):
        keys = [version_key(scheme, v) for v in versions]
        self.assertNotIn(None, keys)
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(set(keys)), len(keys))

    def test_pep440(self):
        self.assertOrdered("pep440", ["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0",
                                      "1.0+abc", "1.0+1", "1.0.post1.dev1", "1.0.post1", "1.1", "1!0.1"])
        self.assertEqual(version_key("pep440", "1.0"), version_key("pep440", "1.0.0"))
        self.assertEqual(version_key("pep440", "v1.0-alpha.1"), version_key("pep440", "1.0a1"))
        self.assertIsNone(version_key("pep440", "latest"))

    def test_semver(self):
        self.assertOrdered("semver", ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
                                      "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "2.0.0"])
        self.assertEqual(version_key("semver", "1.0.0+a"), version_key("semver", "1.0.0+b"))
        for bad in ("1.0", "01.0.0", "v1.0.0", "1.0.0rc1", "1.0.0-01"):
            self.assertIsNone(version_key("semver", bad), bad)


class RangeTests(unittest.TestCase):
    def check(self, record, yes, no, eco="npm"):
        for v in yes:
            self.assertIs(is_affected(v, record, eco), True, v)
        for v in no:
            self.assertIs(is_affected(v, record, eco), False, v)

    def test_events(self):
        self.check({"ranges": [rng("SEMVER", ("introduced", "0"), ("fixed", "2.0.0"))]}, ["0.0.1", "1.9.9"], ["2.0.0"])
        self.check({"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("last_affected", "1.5.0"))]},
                   ["1.0.0", "1.5.0"], ["0.9.0", "1.5.1"])
        self.check({"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("limit", "2.0.0"))]}, ["1.5.0"], ["2.0.0"])
        self.check({"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("limit", "*"))]}, ["9.0.0"], ["0.1.0"])
        self.check({"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("fixed", "1.2.0"),
                                   ("introduced", "2.0.0"), ("fixed", "2.1.0"))]},
                   ["1.1.0", "2.0.5"], ["1.5.0", "2.1.0"])

        self.check({"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("last_affected", "1.0.0"))]},
                   ["1.0.0"], ["1.0.1"])
        self.check({"ranges": [rng("SEMVER", ("introduced", "0"), ("fixed", "2.0.0"),
                                   ("introduced", "2.0.0"), ("fixed", "3.0.0"))]}, ["2.0.0"], ["3.0.0"])
        self.check({"ranges": [rng("ECOSYSTEM", ("introduced", "1.2"), ("fixed", "2"))]}, ["1.2.0"], ["2.0.0"])
        self.assertIsNone(is_affected("1.5.0", {"ranges": [rng("SEMVER", ("introduced", "1.2"))]}, "npm"))

    def test_multiple_ranges_and_explicit_versions(self):
        record = {"versions": ["0.5.0"], "ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("fixed", "1.1.0")),
                                                    rng("SEMVER", ("introduced", "2.0.0"), ("fixed", "2.1.0")),
                                                    rng("GIT", ("introduced", "abc"))]}
        self.check(record, ["0.5.0", "1.0.5", "2.0.0"], ["0.6.0", "1.5.0"])
        self.check({"versions": ["1.0"]}, ["1.0.0"], ["1.0.1"], "PyPI")

    def test_range_type_selects_ordering(self):
        record = {"ranges": [rng("ECOSYSTEM", ("introduced", "1.0a1"), ("fixed", "1.0"))]}
        self.check(record, ["1.0b1"], ["1.0"], "PyPI")
        self.assertIsNone(is_affected("1.0b1", record, "npm"))
        semver = {"ranges": [rng("SEMVER", ("introduced", "1.0.0-rc.1"), ("fixed", "1.0.0"))]}
        self.assertIsNone(is_affected("1.0rc1", semver, "PyPI"))

    def test_unsupported_or_ambiguous_ranges(self):
        for record in (
            {},
            {"ranges": [rng("GIT", ("introduced", "abc"))]},
            {"ranges": [rng("OTHER", ("introduced", "0"))]},
            {"ranges": [rng("SEMVER", ("fixed", "1.0.0"))]},
            {"ranges": [rng("SEMVER", ("introduced", "0"), ("fixed", "1.0.0"), ("last_affected", "2.0.0"))]},
            {"ranges": [rng("SEMVER", ("introduced", "0"), ("introduced", "1.0.0"))]},
            {"ranges": [rng("SEMVER", ("introduced", "2.0.0"), ("fixed", "1.0.0"))]},
            {"ranges": [rng("SEMVER", ("introduced", "nope"))]},
            {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0", "fixed": "1.0.0"}]}]},
            {"versions": ["weird"]},
        ):
            self.assertIsNone(is_affected("1.5.0", record, "npm"), record)
        mixed = {"ranges": [rng("OTHER", ("introduced", "0")), rng("SEMVER", ("introduced", "0"))]}
        self.assertIs(is_affected("1.0.0", mixed, "npm"), True)


class ConstraintTests(unittest.TestCase):
    def cases(self, eco, table):
        for text, yes, no in table:
            for v in yes:
                self.assertTrue(allows(eco, text, v), (text, v))
            for v in no:
                self.assertFalse(allows(eco, text, v), (text, v))

    def test_pep440_requirements(self):
        self.cases("PyPI", [
            (">=1.0,<2.0", ["1.0", "1.9"], ["0.9", "2.0"]),
            ("(>=1.0, <2.0)", ["1.5"], ["2.0"]),
            ("~=1.4", ["1.4", "1.9"], ["1.3", "2.0"]),
            ("~=1.4.2", ["1.4.9"], ["1.4.1", "1.5"]),
            ("==1.*", ["1.0", "1.9"], ["2.0"]),
            ("!=1.5", ["1.4", "1.6"], ["1.5"]),
            ("!=1.*", ["0.9", "2.0"], ["1.2"]),
            (">1.0", ["1.0.1"], ["1.0"]),
            ("<=1.0", ["1.0", "1.0+local"], ["1.0.1"]),
            ("==1.0", ["1.0.0"], ["1.0.1"]),
        ])
        for bad in ("^1.0", "~1.0", "1.x", "1.0", ">=1 || <0", "~=1", ">=1.*", "@ https://x", ">=1,"):
            self.assertIsNone(parse_constraint("PyPI", bad), bad)

    def test_npm_requirements(self):
        self.cases("npm", [
            ("^1.2.0", ["1.2.0", "1.9.0"], ["1.1.0", "2.0.0"]),
            ("^0.2.3", ["0.2.9"], ["0.3.0"]),
            ("^0.0.3", ["0.0.3"], ["0.0.4"]),
            ("~1.2.3", ["1.2.9"], ["1.3.0"]),
            ("1.x", ["1.0.0", "1.9.9"], ["2.0.0"]),
            ("1.2.*", ["1.2.5"], ["1.3.0"]),
            ("*", ["0.0.1", "99.0.0"], []),
            (">=1.0.0 <2.0.0", ["1.5.0"], ["2.0.0"]),
            ("1.2.3 - 2.3", ["1.2.3", "2.3.9"], ["2.4.0"]),
            ("<1.0.0 || >=3.0.0", ["0.5.0", "3.1.0"], ["2.0.0"]),
            (">1.2", ["1.3.0"], ["1.2.9"]),
            ("<=1.2", ["1.2.9"], ["1.3.0"]),
            ("v1.2.3", ["1.2.3"], ["1.2.4"]),
        ])
        for bad in ("latest", "~=1.0", "==1.0.0", ">=1.0.0,<2.0.0", "file:../x", "git+https://x", "workspace:*",
                    "npm:other@1.0.0", "!=1.0.0"):
            self.assertIsNone(parse_constraint("npm", bad), bad)

    def test_cargo_requirements(self):
        self.cases("crates.io", [
            ("1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0"]),
            ("0.2", ["0.2.5"], ["0.3.0"]),
            ("^1.2", ["1.5.0"], ["2.0.0"]),
            ("~1.2.3", ["1.2.8"], ["1.3.0"]),
            ("=1.2.3", ["1.2.3"], ["1.2.4"]),
            ("1.*", ["1.9.0"], ["2.0.0"]),
            ("*", ["0.1.0"], []),
            (">=1.2, <1.5", ["1.3.0"], ["1.5.0"]),
        ])
        for bad in ("1.x", "^1.0 || ^2.0", ">=1.0 <2.0", "~=1.0", "1.0 - 2.0", "v1.0.0", "^1.*", ""):
            self.assertIsNone(parse_constraint("crates.io", bad), bad)

    def test_overlap(self):
        record = {"ranges": [rng("SEMVER", ("introduced", "1.0.0"), ("fixed", "1.4.0"))]}
        self.assertTrue(overlaps(parse_constraint("npm", "^1.2.0"), record, "npm"))
        self.assertFalse(overlaps(parse_constraint("npm", "^1.4.0"), record, "npm"))
        self.assertTrue(overlaps(parse_constraint("npm", "~2.0.0"), {"versions": ["2.0.3"]}, "npm"))
        self.assertIsNone(overlaps(parse_constraint("npm", "^1.0.0"), {"ranges": [rng("GIT", ("introduced", "a"))]}, "npm"))
        self.assertIsNone(overlaps(parse_constraint("PyPI", ">=1.0"), record, "PyPI"))
