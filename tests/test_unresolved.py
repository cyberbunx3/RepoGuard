import json
from datetime import timedelta
from unittest import mock

from helpers import FIXTURES, FolderCase, build_store, rules
from repoguard.engine.model import Category, CoverageStatus, Outcome
from repoguard.engine.runner import run_inspection
from repoguard.reference import store, update
from repoguard.reference.sources import VULNERABILITIES, ReferenceDataError
from test_reference import archive, archive_route, osv, registry_routes
from test_retrieval import FakeNet
from test_versions import rng

GOOD = [rng("ECOSYSTEM", ("introduced", "0"), ("fixed", "2.0"))]
BAD_RANGE = [rng("ECOSYSTEM", ("introduced", "0"), ("last_affected", "2.6.0-NA"))]


def adv(id_, package, **extra):
    return {"id": id_, "ecosystem": "PyPI", "package": package, **extra}


class UnresolvedTests(FolderCase):
    def setUp(self):
        super().setUp()
        data = json.loads((FIXTURES / "reference.json").read_text())
        data["vulnerabilities"] = [
            adv("GHSA-ver-1", "version-lib", versions=["1.0", "2.0.1rc2-git"],
                ranges=[rng("ECOSYSTEM", ("introduced", "1.0"), ("fixed", "2.0"))]),
            adv("PYSEC-rng-1", "range-lib", ranges=BAD_RANGE),
            adv("GHSA-mix-1", "mixed-lib", ranges=GOOD, severity="high"),
            adv("PYSEC-mix-2", "mixed-lib", ranges=BAD_RANGE),
            adv("GHSA-dup-1", "dup-lib", ranges=GOOD, aliases=["PYSEC-dup-1"]),
            adv("PYSEC-dup-1", "dup-lib", ranges=BAD_RANGE, aliases=["GHSA-dup-1"]),
            adv("GHSA-oth-1", "other-lib", ranges=GOOD, aliases=["PYSEC-oth-1"]),
            adv("PYSEC-oth-1", "split-lib", ranges=BAD_RANGE, aliases=["GHSA-oth-1"]),
            adv("GHSA-shr-1", "shared-lib", ranges=GOOD, aliases=["CVE-1"]),
            adv("PYSEC-shr-1", "shared-lib", ranges=BAD_RANGE, aliases=["CVE-1"]),
            adv("GHSA-both-1", "both-lib", ranges=BAD_RANGE, aliases=["PYSEC-both-1"]),
            adv("PYSEC-both-1", "both-lib", ranges=BAD_RANGE, aliases=["GHSA-both-1"]),
            adv("GHSA-ok-1", "clean-lib", ranges=GOOD),
        ]
        self.ref = self.reference(data)

    def check(self, requirement):
        self.write("requirements.txt", requirement + "\n")
        return run_inspection(self.project, self.ref)

    def test_unresolved_version_and_range(self):
        for req in ("version-lib==3.0", "range-lib==3.0", "range-lib>=3.0", "version-lib>=3.0"):
            report = self.check(req)
            self.assertEqual(report.outcome, Outcome.INCOMPLETE, req)
            self.assertEqual({g.category for g in report.gaps}, {Category.VULNERABILITIES})
        self.assertEqual(rules(self.check("version-lib==1.5")), {"vulnerabilities.known_dependency"})

    def test_resolved_finding_stays_visible(self):
        report = self.check("mixed-lib==1.0")
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(rules(report), {"vulnerabilities.known_dependency", "vulnerabilities.uncertain_dependency"})
        self.assertIn("High-risk", report.summary)
        self.assertEqual(len(report.high_risk_findings), 1)

    def test_alias_coverage(self):
        self.assertEqual(self.check("dup-lib==3.0").outcome, Outcome.INCOMPLETE)
        self.assertEqual(rules(self.check("dup-lib==1.0")),
                         {"vulnerabilities.known_dependency", "vulnerabilities.uncertain_dependency"})
        for req in ("split-lib==3.0", "shared-lib==3.0", "both-lib==3.0"):
            self.assertEqual(self.check(req).outcome, Outcome.INCOMPLETE, req)

    def test_unrelated_and_comparable_versions(self):
        for req in ("unrelated-lib==1.0", "clean-lib==3.0", "clean-lib>=2.0"):
            report = self.check(req)
            self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES, req)
            self.assertEqual({c.status for c in report.coverage}, {CoverageStatus.COMPLETE})
        self.assertEqual(self.check("clean-lib==1.0").outcome, Outcome.USE_CAUTION)

    def test_incomparable_dependency_versions(self):
        for req in ("clean-lib==nightly", "clean-lib", "clean-lib>=latest"):
            self.assertEqual(self.check(req).outcome, Outcome.INCOMPLETE, req)
        self.write("requirements.txt", "")
        self.write("package-lock.json", json.dumps({"packages": {"node_modules/bad-fixture-pkg": {"version": "x"}}}))
        self.assertEqual(run_inspection(self.project, self.ref).outcome, Outcome.INCOMPLETE)


class RegistryFallbackTests(FolderCase):
    def routes(self):
        routes = registry_routes()
        routes[update.archive_url("PyPI")] = archive_route(archive([osv("GHSA-a"), osv("MAL-1")]))
        return routes

    def limited(self):
        routes = self.routes()
        routes[f"{update.REGISTRY_REPO}/commits/master"] = (429, b"", {})
        return FakeNet(routes)

    def test_invalid_snapshot_is_rejected(self):
        root = self.base / "ref"
        update.update_reference(["PyPI"], root, client_factory=FakeNet(self.routes()).client)
        before = (root / store.MANIFEST).read_bytes()
        snap = next(root.glob("source-*.yaml"))
        snap.write_bytes(snap.read_bytes() + b"\n")
        with self.assertRaises(ReferenceDataError):
            update.update_reference(["PyPI"], root, client_factory=self.limited().client)
        self.assertEqual((root / store.MANIFEST).read_bytes(), before)

    def test_future_dated_snapshot_is_rejected(self):
        root = self.base / "ref"
        future = store.now() + timedelta(days=1)
        with mock.patch.object(store, "now", return_value=future):
            update.update_reference(["PyPI"], root, client_factory=FakeNet(self.routes()).client)
        self.assertTrue(store.read_manifest(root)["datasets"][VULNERABILITIES]["PyPI"])
        before = (root / store.MANIFEST).read_bytes()
        with self.assertRaises(ReferenceDataError):
            update.update_reference(["PyPI"], root, client_factory=self.limited().client)
        self.assertEqual((root / store.MANIFEST).read_bytes(), before)
        self.assertEqual(store.status(root)[0]["state"], "damaged")

    def test_status_reports_each_failure_state(self):
        data = json.loads((FIXTURES / "reference.json").read_text())
        root = build_store(self.base / "ref", data, age_days=10)
        entry = store.read_manifest(root)["datasets"][VULNERABILITIES]["npm"]
        (root / entry["file"]).write_text("{}")
        states = {(r["capability"], r["ecosystem"]): r["state"] for r in store.status(root)}
        self.assertEqual(states[("Vulnerability", "PyPI")], "fresh")
        self.assertEqual(states[("Vulnerability", "npm")], "damaged")
        self.assertEqual(states[("Vulnerability", "crates.io")], "missing")
        self.assertEqual(states[("Malicious-package", "PyPI")], "outdated")
        (root / store.MANIFEST).write_text("{")
        self.assertEqual({r["state"] for r in store.status(root)}, {"damaged"})
