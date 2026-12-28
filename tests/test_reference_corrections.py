import json
from datetime import timedelta
from email.utils import format_datetime
from unittest import mock

from helpers import FIXTURES, REGISTRY, FolderCase, rules
from repoguard.engine.model import Category, Outcome
from repoguard.engine.runner import run_inspection
from repoguard.engine.vulnerabilities.constraints import parse_constraint
from repoguard.engine.vulnerabilities.versions import is_affected, version_key
from repoguard.reference import store, update
from repoguard.reference.convert import convert_archive
from repoguard.reference.sources import MALICIOUS, VULNERABILITIES, ReferenceDataError, parse_registry
from repoguard.report.text import render, view
from test_reference import archive, archive_route, osv, registry_routes
from test_retrieval import FakeNet
from test_versions import rng

CRATES = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def fixture():
    data = json.loads((FIXTURES / "reference.json").read_text())
    data["ecosystems"].append("crates.io")
    return data


class ConversionCorrections(FolderCase):
    def convert(self, records, eco="PyPI", extra=()):
        path = self.base / "a.zip"
        path.write_bytes(archive(records, extra))
        return convert_archive(path, eco, parse_registry(REGISTRY))

    def test_exclusion_metadata_and_verified_alias(self):
        regex = osv("OSV-2026-1125", name="mrab-regex", aliases=["CVE-2026-1", "bad alias!"])
        regex["affected"][0]["ranges"] = [{"type": "GIT", "repo": "https://github.com/mrabarnett/mrab-regex",
                                           "events": [{"introduced": "abc"}]}]
        other = osv("OSV-2", name="mrab-regex")
        pillow = osv("OSV-2022-1074", name="pillow")
        result = self.convert([regex, other, pillow, osv("GHSA-a")], extra=[("GHSA-x.json", b"{")])
        vuln = result.datasets[VULNERABILITIES]
        by_id = {x["id"]: x for x in vuln.exclusions}
        self.assertEqual(by_id["OSV-2026-1125"], {
            "id": "OSV-2026-1125", "source": "oss-fuzz-vulns", "ecosystem": "PyPI", "package": "mrab-regex",
            "reason": "ecosystem_mismatch", "aliases": ["CVE-2026-1"], "package_alias": "regex"})
        self.assertNotIn("package_alias", by_id["OSV-2"])
        self.assertEqual(by_id["OSV-2022-1074"]["package"], "pillow")
        self.assertEqual(vuln.unscoped, 1)
        self.assertNotIn("pillow", vuln.packages)

    def test_unidentifiable_package_is_unscoped(self):
        record = osv("OSV-1", affected=[{"package": {"ecosystem": "PyPI"}}])
        vuln = self.convert([record, osv("GHSA-a")]).datasets[VULNERABILITIES]
        self.assertEqual((vuln.unscoped, vuln.exclusions), (1, []))

    def test_rustsec_urls_and_cvss_v4(self):
        record = osv("RUSTSEC-2021-0155", "crates.io", aliases=["GHSA-hf79-8hjp-rrvq"],
                     database_specific={"license": "CC-BY-4.0"}, severity=[{"type": "CVSS_V4", "score": V4}],
                     references=[{"type": "PACKAGE", "url": "https://crates.io/crates/pkg"},
                                 {"type": "ADVISORY", "url": "https://rustsec.org/advisories/RUSTSEC-2021-0155.html"},
                                 {"type": "WEB", "url": "https://example.org/commit"}])
        entry = self.convert([record], "crates.io").datasets[VULNERABILITIES].packages["pkg"][0]
        self.assertEqual(entry["advisory_urls"], ["https://github.com/advisories/GHSA-hf79-8hjp-rrvq",
                                                  "https://rustsec.org/advisories/RUSTSEC-2021-0155.html",
                                                  "https://example.org/commit"])
        self.assertEqual(entry["cvss"], [{"type": "CVSS_V4", "score": V4}])
        self.assertNotIn("severity", entry)


class UpdateCorrections(FolderCase):
    def setUp(self):
        super().setUp()
        self.root = self.base / "ref"

    def net(self, body=None, **headers):
        routes = registry_routes()
        status, data, base = archive_route(body or archive([osv("GHSA-a"), osv("MAL-1"), osv("OSV-1", name="x")]))
        routes[update.archive_url("PyPI")] = (status, data, {**base, **headers})
        return FakeNet(routes)

    def run_update(self, net):
        return update.update_reference(["PyPI"], self.root, client_factory=net.client)

    def limited(self):
        net = self.net()
        net.routes[f"{update.REGISTRY_REPO}/commits/master"] = (403, b"", {"x-ratelimit-remaining": "0"})
        return net

    def provenance(self):
        return store.read_manifest(self.root)["datasets"][VULNERABILITIES]["PyPI"]["provenance"]

    def test_registry_fallback(self):
        with self.assertRaises(ReferenceDataError):
            self.run_update(self.limited())
        self.assertTrue(self.run_update(self.net())[0].ok)
        original = self.provenance()["registry"]
        self.assertIn("fetched", original)
        later = store.now() + timedelta(days=29)
        with mock.patch.object(store, "now", return_value=later):
            self.assertTrue(self.run_update(self.limited())[0].ok)
        self.assertEqual(self.provenance()["registry"], {**original, "fallback": True})
        before = (self.root / store.MANIFEST).read_bytes()
        with mock.patch.object(store, "now", return_value=later + timedelta(days=2)):
            with self.assertRaisesRegex(ReferenceDataError, "30 days"):
                self.run_update(self.limited())
        self.assertEqual((self.root / store.MANIFEST).read_bytes(), before)

    def test_future_timestamp_keeps_previous_data(self):
        self.run_update(self.net())
        before = (self.root / store.MANIFEST).read_bytes()
        future = format_datetime(store.now() + timedelta(days=2), usegmt=True)
        result = self.run_update(self.net(**{"Last-Modified": future}))[0]
        self.assertFalse(result.ok)
        self.assertIn("future", result.message)
        self.assertEqual((self.root / store.MANIFEST).read_bytes(), before)
        p = {**self.provenance(), "source_timestamp": store.stamp(store.now() + timedelta(days=1))}
        with self.assertRaises(ValueError):
            store.freshness(VULNERABILITIES, p)

    def test_status_verifies_checksums(self):
        self.run_update(self.net())
        entry = store.read_manifest(self.root)["datasets"][MALICIOUS]["PyPI"]
        path = self.root / entry["file"]
        path.write_bytes(path.read_bytes().replace(b"pkg", b"pkk"))
        states = {(r["capability"], r["ecosystem"]): r["state"] for r in store.status(self.root)}
        self.assertEqual(states[("Malicious-package", "PyPI")], "damaged")
        self.assertEqual(states[("Vulnerability", "PyPI")], "fresh")
        view_ = store.ReferenceStore(self.root).get(VULNERABILITIES, "PyPI")
        self.assertEqual(view_.excluded_for("x")[0]["id"], "OSV-1")


class MatchingCorrections(FolderCase):
    def scan_with(self, ref):
        return run_inspection(self.project, ref)

    def test_exclusions_only_affect_named_packages(self):
        item = {"id": "OSV-2026-1125", "source": "oss-fuzz-vulns", "ecosystem": "PyPI", "package": "mrab-regex",
                "reason": "ecosystem_mismatch", "package_alias": "regex", "aliases": ["CVE-1"]}
        npm = {"id": "GSD-2022-1000008", "source": "uvi", "ecosystem": "npm", "package": "faker.js",
               "reason": "ecosystem_mismatch"}
        ref = self.reference(fixture(), exclusions={VULNERABILITIES: [item], MALICIOUS: [npm]})
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        self.assertEqual(self.scan_with(ref).outcome, Outcome.NO_KNOWN_ISSUES)
        self.write("requirements.txt", "regex==2026.7.19\n")
        report = self.scan_with(ref)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(report.findings, [])
        self.assertIn("OSV-2026-1125, CVE-1", report.gaps[0].reason)
        self.write("package.json", '{"dependencies": {"faker.js": "2.0.0"}}')
        self.assertEqual({g.category for g in self.scan_with(ref).gaps}, {Category.VULNERABILITIES, Category.MALWARE})

    def test_unreadable_listed_version_is_incomplete(self):
        record = {"versions": ["0.1-bulbasaur"], "ranges": [rng("ECOSYSTEM", ("introduced", "0.1"), ("fixed", "1.0"))]}
        self.assertIsNone(is_affected("2.0", record, "PyPI"))
        self.assertIs(is_affected("0.5", record, "PyPI"), True)

    def test_resolved_alias_covers_unresolved_duplicate(self):
        data = fixture()
        broken = {"id": "PYSEC-0000-7", "ecosystem": "PyPI", "package": "safe-lib", "aliases": ["PYSEC-0000-2"],
                  "ranges": [rng("GIT", ("introduced", "abc"))]}
        data["vulnerabilities"].append(broken)
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        self.assertEqual(self.scan_with(self.reference(data)).outcome, Outcome.INCOMPLETE)
        broken["ranges"] = [rng("ECOSYSTEM", ("introduced", "0"), ("last_affected", "1.0"),
                                ("last_affected", "1.4"))]
        self.assertEqual(self.scan_with(self.reference(data)).outcome, Outcome.NO_KNOWN_ISSUES)
        broken["aliases"] = ["CVE-9999"]
        self.assertEqual(self.scan_with(self.reference(data)).outcome, Outcome.INCOMPLETE)
        broken.update(aliases=["PYSEC-0000-2"], package="other-lib")
        self.write("requirements.txt", "other-lib==2.0.0\n")
        self.assertEqual(self.scan_with(self.reference(data)).outcome, Outcome.INCOMPLETE)

    def test_cvss_v4_and_advisory_links_are_displayed(self):
        data = fixture()
        data["vulnerabilities"].append({
            "id": "RUSTSEC-0000-1", "ecosystem": "crates.io", "package": "rust-lib", "versions": ["1.0.0"],
            "cvss": [{"type": "CVSS_V4", "score": V4}], "license": "CC-BY-4.0",
            "advisory_urls": ["https://github.com/advisories/GHSA-hf79-8hjp-rrvq"]})
        self.write("Cargo.lock", f'[[package]]\nname = "rust-lib"\nversion = "1.0.0"\n{CRATES}')
        report = self.scan_with(self.reference(data))
        self.assertEqual(report.outcome, Outcome.USE_CAUTION)
        detail = report.findings[0].detail
        for text in ("Severity not supplied", V4, "https://github.com/advisories/GHSA-hf79-8hjp-rrvq"):
            self.assertIn(text, detail)
            self.assertIn(text, json.dumps(view(report)))
        self.assertIn("Severity not supplied", render(report))

    def test_dependency_findings_are_not_capped(self):
        data = fixture()
        for i in range(8):
            data["vulnerabilities"].append({"id": f"GHSA-n-{i}", "ecosystem": "npm", "package": f"v{i}",
                                            "versions": ["1.0.0"]})
            data["malicious_packages"].append({"id": f"MAL-n-{i}", "ecosystem": "npm", "package": f"m{i}",
                                               "versions": ["1.0.0"]})
        packages = {f"node_modules/{p}{i}": {"version": "1.0.0",
                                             "resolved": f"https://registry.npmjs.org/{p}{i}/-/{p}{i}-1.0.0.tgz"}
                    for p in "vm" for i in range(8)}
        self.write("package-lock.json", json.dumps({"packages": packages}))
        report = self.scan_with(self.reference(data))
        for rule in ("vulnerabilities.known_dependency", "malware.malicious_package"):
            self.assertEqual(sum(f.rule_id == rule for f in report.findings), 8)


class DependencyCorrections(FolderCase):
    def test_poetry_constraints(self):
        def allows(text, version):
            c = parse_constraint("PyPI", text, "poetry")
            self.assertIsNotNone(c, text)
            return any(iv.contains(version_key("pep440", version)) for iv in c.intervals)

        for text, yes, no in [
            ("^1.2.3", ["1.2.3", "1.9"], ["1.2.2", "2.0"]),
            ("^0.2.3", ["0.2.9"], ["0.3.0"]),
            ("^0.0.3", ["0.0.3"], ["0.0.4"]),
            ("^0.0", ["0.0.5"], ["0.1"]),
            ("~1.2.3", ["1.2.9"], ["1.3"]),
            ("~1", ["1.9"], ["2.0"]),
            ("*", ["0.1", "9"], []),
            ("1.*", ["1.5"], ["2.0"]),
            ("1.2.*", ["1.2.5"], ["1.3"]),
            (">=1.0,<2.0", ["1.5"], ["2.0"]),
            (">=1.0 <2.0", ["1.5"], ["2.0"]),
            ("^1.0 || ^3.0", ["1.5", "3.1"], ["2.5"]),
            ("1.0rc1", ["1.0rc1"], ["1.0"]),
            ("~=1.4", ["1.9"], ["2.0"]),
        ]:
            for v in yes:
                self.assertTrue(allows(text, v), (text, v))
            for v in no:
                self.assertFalse(allows(text, v), (text, v))
        for bad in ("^", "1.x", ">=1.0 <", "^1.*", "latest"):
            self.assertIsNone(parse_constraint("PyPI", bad, "poetry"), bad)
        self.assertIsNone(parse_constraint("PyPI", "^1.0"))

    def test_pyproject_tables_and_groups(self):
        ref = self.reference()
        for body in ('[tool.poetry.dependencies]\nfixture-lib = {version = "^1.0", optional = true}\n',
                     '[tool.poetry.group.dev.dependencies]\nfixture-lib = "~1.1"\n',
                     '[tool.poetry.dev-dependencies]\nfixture-lib = "1.*"\n',
                     '[project.optional-dependencies]\nweb = ["fixture-lib>=1.0"]\n',
                     '[dependency-groups]\ntest = ["fixture-lib>=1.0"]\nall = [{include-group = "test"}]\n'):
            self.write("pyproject.toml", body)
            report = run_inspection(self.project, ref)
            self.assertEqual(report.outcome, Outcome.USE_CAUTION, body)
            self.assertEqual(rules(report), {"vulnerabilities.potential_exposure"})
        for body in ('[tool.poetry.dependencies]\nlib = {git = "https://example.org/lib.git"}\n',
                     '[tool.poetry.dependencies]\nlib = {path = "../lib", version = "1.0"}\n',
                     '[tool.poetry.dependencies]\nlib = {url = "https://example.org/lib.whl"}\n',
                     '[project]\ndependencies = ["lib @ https://example.org/lib.whl"]\n'):
            self.write("pyproject.toml", body)
            self.assertEqual(run_inspection(self.project, ref).outcome, Outcome.INCOMPLETE, body)

    def test_cargo_manifest_and_lockfile(self):
        data = fixture()
        data["vulnerabilities"].append({"id": "RUSTSEC-0000-1", "ecosystem": "crates.io",
                                        "package": "rust-lib", "versions": ["1.0.0"]})
        ref = self.reference(data)
        self.write("Cargo.toml", '[package]\nname = "app"\n[dependencies]\nrust-lib = "1.0"\n')
        self.assertEqual(run_inspection(self.project, ref).outcome, Outcome.INCOMPLETE)
        lock = f'[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["rust-lib"]\n[[package]]\nname = "rust-lib"\nversion = "1.0.0"\n{CRATES}'
        self.write("Cargo.lock", lock)
        report = run_inspection(self.project, ref)
        self.assertEqual(report.outcome, Outcome.USE_CAUTION)
        self.assertEqual(rules(report), {"vulnerabilities.known_dependency"})
        self.write("Cargo.toml", '[package]\nname = "app"\n[dependencies]\nrust-lib = "1.0"\nmissing = "2"\n')
        self.assertTrue(any("missing" in g.reason for g in run_inspection(self.project, ref).gaps))
        self.write("Cargo.toml", '[package]\nname = "app"\n[dependencies]\nrust-lib = "1.0"\n')
        self.write("Cargo.lock", lock + '[[package]]\nname = "g"\nversion = "1.0.0"\nsource = "git+https://e.org/g"\n')
        self.assertEqual(run_inspection(self.project, ref).outcome, Outcome.INCOMPLETE)
