import json

from helpers import FIXTURES, FolderCase, inspect_folder, rules
from repoguard.engine.model import Category, Certainty, CoverageStatus, GapKind, Outcome
from repoguard.engine.runner import run_inspection
from repoguard.reference import store
from repoguard.reference.sources import MALICIOUS, VULNERABILITIES


class VulnerabilityTests(FolderCase):
    def test_matches_vulnerable_and_malicious_packages(self):
        report = inspect_folder(FIXTURES / "deps", reference_path=self.reference())
        vuln = [f for f in report.findings if f.rule_id == "vulnerabilities.known_dependency"]
        self.assertEqual(len(vuln), 1)
        self.assertIn("CVE-0000-0001", vuln[0].references)
        self.assertIn("malware.malicious_package", rules(report))
        self.assertEqual(report.outcome, Outcome.HIGH_RISK)

    def test_missing_or_tampered_reference_is_incomplete(self):
        self.assertEqual(inspect_folder(FIXTURES / "deps").outcome, Outcome.INCOMPLETE)
        ref = self.reference()
        for path in ref.glob("vulnerabilities-*.json"):
            path.write_text(path.read_text() + " ")
        report = inspect_folder(FIXTURES / "deps", reference_path=ref)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertTrue(any("damaged" in g.reason for g in report.gaps))

    def test_reference_inside_project_is_rejected(self):
        self.write("requirements.txt", "fixture-lib==1.2.0\n")
        inside = self.write("ref.json", (FIXTURES / "reference.json").read_text())
        report = self.scan(reference_path=inside)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertNotIn("vulnerabilities.known_dependency", rules(report))

    def test_unknown_version_scheme_is_uncertain(self):
        self.write("requirements.txt", "fixture-lib==1.2.0-nightly\n")
        report = self.scan(reference_path=self.reference())
        self.assertEqual(report.findings[0].certainty, Certainty.UNCERTAIN)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)

    def test_unpinned_and_unsupported_dependencies(self):
        self.write("requirements.txt", "other-lib>=1.0\n")
        report = self.scan(reference_path=self.reference())
        self.assertTrue(any("do not pin" in n for c in report.checks for n in c.notes))
        self.write("go.mod", "module example\n")
        self.assertEqual(self.scan(reference_path=self.reference()).outcome, Outcome.INCOMPLETE)

    def test_insecure_settings(self):
        self.write("client.py", "import requests\nrequests.get(url, verify=False)\nDEBUG = True\n")
        self.assertTrue({"vulnerabilities.tls_verification_disabled",
                         "vulnerabilities.debug_enabled"} <= rules(self.scan()))


class ReferenceCoverageTests(FolderCase):
    def fixture(self):
        return json.loads((FIXTURES / "reference.json").read_text())

    def test_outdated_data_still_reports_matches(self):
        report = inspect_folder(FIXTURES / "deps", reference_path=self.reference(age_days=31))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertTrue({"vulnerabilities.known_dependency", "malware.malicious_package"} <= rules(report))
        self.assertEqual({g.category for g in report.gaps}, {Category.VULNERABILITIES, Category.MALWARE})

    def test_capabilities_age_independently(self):
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        report = self.scan(reference_path=self.reference(age_days=10))
        self.assertEqual([(g.category, g.kind) for g in report.gaps], [(Category.MALWARE, GapKind.UNAVAILABLE)])
        self.assertTrue(any("does not prove" in n for c in report.checks for n in c.notes))
        self.assertTrue(any("CC-BY 4.0" in n for c in report.checks for n in c.notes))

    def test_damage_and_exclusions_are_scoped(self):
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        ref = self.reference(excluded={VULNERABILITIES: {"unknown_source": 2}})
        report = self.scan(reference_path=ref)
        self.assertEqual([g.category for g in report.gaps], [Category.VULNERABILITIES])
        self.assertIn("2 records whose affected packages", report.gaps[0].reason)
        ref = self.reference()
        entry = store.read_manifest(ref)["datasets"][MALICIOUS]["PyPI"]
        (ref / entry["file"]).write_text("{}")
        report = self.scan(reference_path=ref)
        self.assertEqual([(g.category, g.kind) for g in report.gaps], [(Category.MALWARE, GapKind.FAILED)])
        self.assertEqual({c.category: c.status for c in report.coverage}[Category.VULNERABILITIES],
                         CoverageStatus.COMPLETE)

    def test_tampered_registry_snapshot_fails(self):
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        ref = self.reference()
        next(ref.glob("source-*.yaml")).write_text("x")
        self.assertEqual(len(self.scan(reference_path=ref).gaps), 2)

    def test_missing_ecosystem(self):
        self.write("Cargo.lock", '[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
        report = self.scan(reference_path=self.reference())
        self.assertEqual({g.category for g in report.gaps}, {Category.VULNERABILITIES, Category.MALWARE})

    def test_alias_duplicates_are_merged(self):
        data = self.fixture()
        data["vulnerabilities"].append({**data["vulnerabilities"][0], "id": "PYSEC-0000-9"})
        self.write("requirements.txt", "fixture-lib==1.2.0rc1\n")
        report = self.scan(reference_path=self.reference(data))
        self.assertEqual([f.rule_id for f in report.findings], ["vulnerabilities.known_dependency"])

    def test_unresolved_range_is_incomplete(self):
        data = self.fixture()
        data["vulnerabilities"][0]["ranges"] = [{"type": "GIT", "events": [{"introduced": "abc"}]}]
        self.write("requirements.txt", "fixture-lib==1.2.0\n")
        self.assertEqual(self.scan(reference_path=self.reference(data)).outcome, Outcome.INCOMPLETE)


class DependencyFormatTests(FolderCase):
    """Each supported dependency format is checked on its own."""

    def setUp(self):
        super().setUp()
        data = json.loads((FIXTURES / "reference.json").read_text())
        data["ecosystems"].append("crates.io")
        semver = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}]
        data["vulnerabilities"] += [
            {"id": "GHSA-npm-1", "ecosystem": "npm", "package": "web-lib", "ranges": semver},
            {"id": "RUSTSEC-0000-1", "ecosystem": "crates.io", "package": "rust-lib", "ranges": semver}]
        self.ref = self.reference(data)

    def check(self, name, content, outcome, rule=None):
        path = self.write(name, content)
        try:
            report = run_inspection(self.project, self.ref)
        finally:
            path.unlink()
        self.assertEqual(report.outcome, outcome, (name, content, report.gaps))
        self.assertEqual(rules(report), {rule} if rule else set(), (name, content))
        return report

    def formats(self, name, make, good, clear, bad):
        report = self.check(name, make(good), Outcome.USE_CAUTION, "vulnerabilities.potential_exposure")
        self.assertEqual(report.findings[0].certainty, Certainty.POTENTIAL)
        self.assertIn("Potential exposure", report.findings[0].detail)
        self.check(name, make(clear), Outcome.NO_KNOWN_ISSUES)
        self.check(name, make(bad), Outcome.INCOMPLETE)

    def test_requirements(self):
        self.formats("requirements.txt", lambda c: f"fixture-lib{c}\n", ">=1.0,<2", ">=1.3", "^1.0")
        self.check("requirements.txt", "fixture-lib\n", Outcome.INCOMPLETE)
        self.check("requirements.txt", "fixture-lib==1.2.0 --hash=sha256:abc\n", Outcome.HIGH_RISK,
                   "vulnerabilities.known_dependency")

    def test_pyproject(self):
        self.formats("pyproject.toml", lambda c: f'[project]\ndependencies = ["fixture-lib{c}"]\n',
                     "~=1.0", ">=1.3", "~1.0")
        self.check("pyproject.toml", '[tool.poetry.dependencies]\nfixture-lib = "^1.0"\n', Outcome.USE_CAUTION,
                   "vulnerabilities.potential_exposure")

    def test_pipfile_lock(self):
        make = lambda c: json.dumps({"default": {"fixture-lib": {"version": c}}})
        self.formats("Pipfile.lock", make, ">=1.0", ">=1.3", "*")
        self.check("Pipfile.lock", make("==1.1"), Outcome.HIGH_RISK, "vulnerabilities.known_dependency")

    def test_poetry_lock(self):
        make = lambda v: f'[[package]]\nname = "fixture-lib"\nversion = "{v}"\n'
        self.check("poetry.lock", make("1.1.0"), Outcome.HIGH_RISK, "vulnerabilities.known_dependency")
        self.check("poetry.lock", make("1.3.0"), Outcome.NO_KNOWN_ISSUES)

    def test_package_json(self):
        self.formats("package.json", lambda c: json.dumps({"dependencies": {"web-lib": c}}),
                     "^1.2.0", "^1.5.0", "latest")
        self.check("package.json", json.dumps({"dependencies": {"web-lib": ">=1.0,<2"}}), Outcome.INCOMPLETE)

    def test_package_lock(self):
        make = lambda v: json.dumps({"packages": {"node_modules/web-lib": {
            "version": v, "resolved": f"https://registry.npmjs.org/web-lib/-/web-lib-{v}.tgz"}}})
        self.check("package-lock.json", make("1.2.0"), Outcome.USE_CAUTION, "vulnerabilities.known_dependency")
        self.check("package-lock.json", make("1.5.0"), Outcome.NO_KNOWN_ISSUES)

    def test_cargo_lock(self):
        make = lambda v: f'[[package]]\nname = "rust-lib"\nversion = "{v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        self.check("Cargo.lock", make("1.2.0"), Outcome.USE_CAUTION, "vulnerabilities.known_dependency")
        self.check("Cargo.lock", make("1.5.0"), Outcome.NO_KNOWN_ISSUES)
        self.check("Cargo.lock", '[[package]]\nname = "rust-lib"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', Outcome.INCOMPLETE)

    def test_malicious_package_constraints(self):
        make = lambda c: json.dumps({"dependencies": {"bad-fixture-pkg": c}})
        self.check("package.json", make("^0.0.1"), Outcome.HIGH_RISK, "malware.malicious_package")
        self.check("package.json", make("^1.0.0"), Outcome.NO_KNOWN_ISSUES)
        self.check("package.json", make("latest"), Outcome.INCOMPLETE)
