import json
import os
import shutil

from helpers import FIXTURES, FolderCase, rules
from repoguard.engine.model import Category, Outcome
from repoguard.engine.runner import run_inspection
from repoguard.engine.vulnerabilities.dependencies import resolve_path
from repoguard.engine.vulnerabilities.discovery import DECLARATION_GAP, MISMATCH_GAP, REFERENCE_GAP, SOURCE_GAP

CRATES = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
BOTH = {Category.VULNERABILITIES, Category.MALWARE}


def npm_entry(name, version, /, **extra):
    resolved = f"https://registry.npmjs.org/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    return {"version": version, "resolved": resolved, **extra}


def npm_lock(**packages):
    return json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, **{
        f"node_modules/{k}": npm_entry(k, v) for k, v in packages.items()}}})


def poetry_lock(**packages):
    body = "".join(f'[[package]]\nname = "{k}"\nversion = "{v}"\n' for k, v in packages.items())
    return body + '[metadata]\nlock-version = "2.0"\n'


def cargo_lock(name, version, *locals_):
    body = "".join(f'[[package]]\nname = "{n}"\nversion = "0.1.0"\ndependencies = ["{name}"]\n' for n in locals_)
    return body + f'[[package]]\nname = "{name}"\nversion = "{version}"\n{CRATES}'


class DependencyCoverageTests(FolderCase):
    def setUp(self):
        FolderCase.setUp(self)
        data = json.loads((FIXTURES / "reference.json").read_text())
        data["ecosystems"].append("crates.io")
        data["vulnerabilities"] += [
            {"id": "GHSA-npm-1", "ecosystem": "npm", "package": "web-lib", "versions": ["1.0.0"], "severity": "high"},
            {"id": "RUSTSEC-1", "ecosystem": "crates.io", "package": "rust-lib", "versions": ["1.0.0"]}]
        data["malicious_packages"] += [
            {"id": "MAL-py-1", "ecosystem": "PyPI", "package": "evil-lib", "versions": ["1.0.0"]},
            {"id": "MAL-rs-1", "ecosystem": "crates.io", "package": "evil-rs", "versions": ["1.0.0"]}]
        self.ref = self.reference(data)

    def run_files(self, files):
        shutil.rmtree(self.project)
        self.project.mkdir()
        for name, content in files.items():
            self.write(name, content if isinstance(content, (str, bytes)) else json.dumps(content))
        return run_inspection(self.project, self.ref)

    def incomplete(self, files, label, found=()):
        report = self.run_files(files)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE, files)
        self.assertEqual({g.category for g in report.gaps if g.reason.startswith(label)}, BOTH, (files, report.gaps))
        self.assertEqual(rules(report), set(found), files)
        return report

    def clean(self, files):
        report = self.run_files(files)
        self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES, (files, report.gaps))
        return report

    def found(self, files, rule):
        report = self.run_files(files)
        self.assertEqual(rules(report), {rule}, (files, report.gaps))
        self.assertEqual(report.gaps, [], files)
        return report

    # Requirements ------------------------------------------------------------

    def test_requirements_file_names(self):
        for name in ("requirements/base.txt", "dev-requirements.txt", "test_requirements.txt",
                     "requirements-dev.txt", "app/requirements/prod.txt"):
            self.found({name: "fixture-lib==1.2.0\n"}, "vulnerabilities.known_dependency")
            self.found({name: "evil-lib==1.0.0\n"}, "malware.malicious_package")
        self.clean({"notes.txt": "fixture-lib==1.2.0\n", "prerequisites.txt": "x y\n"})

    def test_nested_includes(self):
        files = {"requirements.txt": "-r deps/base.txt\n", "deps/base.txt": "--requirement=more/inner.cfg\n",
                 "deps/more/inner.cfg": "-r../../evil.txt\n", "evil.txt": "evil-lib==1.0.0\n"}
        report = self.found(files, "malware.malicious_package")
        self.assertEqual(report.findings[0].file, "evil.txt")
        files["evil.txt"] = "fixture-lib==1.2.0\n"
        self.found(files, "vulnerabilities.known_dependency")
        diamond = {"requirements.txt": "-r a.txt\n-r b.txt\n", "a.txt": "-r c.txt\n", "b.txt": "-r c.txt\n",
                   "c.txt": "safe-lib==2.0.0\n"}
        self.clean(diamond)

    def test_missing_unreadable_and_cyclic_includes(self):
        self.incomplete({"requirements.txt": "-r missing.txt\n"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "-r blob.bin\n", "blob.bin": b"\x00\x01\x02"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "-r go.mod\n", "go.mod": "module x\n"}, DECLARATION_GAP)
        report = self.incomplete({"requirements.txt": "-r a.txt\n", "a.txt": "-r requirements.txt\nevil-lib==1.0.0\n"},
                                 DECLARATION_GAP, {"malware.malicious_package"})
        self.assertTrue(any("cycle" in g.reason for g in report.gaps))
        self.incomplete({"requirements.txt": "-r requirements.txt\n"}, DECLARATION_GAP)

    def test_includes_cannot_escape(self):
        (self.base / "outside.txt").write_text("evil-lib==1.0.0\n")
        for target in ("../outside.txt", "sub/../../outside.txt", str(self.base / "outside.txt"),
                       "https://example.org/r.txt", "file:///etc/passwd", "~/r.txt", "${HOME}/r.txt",
                       "'..\\outside.txt'", "C:/r.txt"):
            self.incomplete({"requirements.txt": f"-r {target}\n"}, SOURCE_GAP)
        self.assertEqual(resolve_path("a/b", "../c.txt"), "a/c.txt")
        self.assertIsNone(resolve_path("a", "../../c.txt"))
        self.write("requirements.txt", "-r link.txt\n")
        os.symlink(self.base / "outside.txt", self.project / "link.txt")
        report = run_inspection(self.project, self.ref)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(rules(report), set())

    def test_editable_and_non_registry_python(self):
        for line in ("-e .", "--editable=../other", "-e git+https://example.org/x.git#egg=x",
                     "git+https://example.org/x.git#egg=fixture-lib", "https://example.org/x.whl",
                     "fixture-lib @ https://example.org/x.whl", "./vendor/lib", "lib-1.0-py3-none-any.whl",
                     "--index-url https://example.org/simple", "--find-links ./wheels"):
            self.incomplete({"requirements.txt": line + "\n"}, SOURCE_GAP)
        self.incomplete({"requirements.txt": "this is not a requirement\n"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "--unknown-option\n"}, DECLARATION_GAP)
        self.clean({"requirements.txt": "-e .[dev]\n", "pyproject.toml": '[project]\nname = "app"\n'})

    def test_requirements_syntax(self):
        self.found({"requirements.txt": "# comment\nfixture-lib[extra]==1.2.0 ; python_version > '3' \\\n"
                                         "    --hash=sha256:abc\n--require-hashes\n"},
                   "vulnerabilities.known_dependency")

    # npm ---------------------------------------------------------------------

    def test_npm_aliases_and_peers(self):
        self.found({"package.json": {"dependencies": {"x": "npm:web-lib@1.0.0"}}}, "vulnerabilities.known_dependency")
        self.found({"package.json": {"dependencies": {"x": "npm:bad-fixture-pkg@0.0.1"}}}, "malware.malicious_package")
        self.found({"package.json": {"peerDependencies": {"web-lib": "1.0.0"}}}, "vulnerabilities.known_dependency")
        self.found({"package.json": {"peerDependencies": {"bad-fixture-pkg": "0.0.1"}}}, "malware.malicious_package")
        self.incomplete({"package.json": {"dependencies": {"x": "npm:"}}}, DECLARATION_GAP)
        lock = {"packages": {"": {}, "node_modules/x": npm_entry("web-lib", "1.0.0", name="web-lib")}}
        self.found({"package.json": {"dependencies": {"x": "npm:web-lib@^1.0.0"}}, "package-lock.json": lock},
                   "vulnerabilities.known_dependency")
        v1 = {"lockfileVersion": 1, "dependencies": {"x": {**npm_entry("bad-fixture-pkg", "0.0.1"), "version": "npm:bad-fixture-pkg@0.0.1"}}}
        self.found({"package-lock.json": v1}, "malware.malicious_package")

    def test_npm_non_registry_sources(self):
        for spec in ("git+https://example.org/x.git", "github:user/repo", "user/repo", "file:../x",
                     "https://example.org/x.tgz", "link:./x", "workspace:*", "catalog:"):
            self.incomplete({"package.json": {"dependencies": {"web-lib": spec}}}, SOURCE_GAP)
        lock = {"packages": {"node_modules/web-lib": {"version": "1.0.0", "resolved": "git+ssh://git@example.org/x"}}}
        self.incomplete({"package-lock.json": lock}, SOURCE_GAP)
        lock = {"packages": {"node_modules/web-lib": {"version": "2.0.0",
                                                      "resolved": "https://registry.npmjs.org/web-lib/-/web-lib-2.0.0.tgz"}}}
        self.clean({"package-lock.json": lock})

    def test_python_non_registry_lock_entries(self):
        self.incomplete({"poetry.lock": '[[package]]\nname = "x"\nversion = "1.0"\n[package.source]\n'
                                         'type = "git"\nurl = "https://example.org/x"\n'}, SOURCE_GAP)
        self.incomplete({"Pipfile.lock": {"default": {"x": {"git": "https://example.org/x", "ref": "abc"}}}},
                        SOURCE_GAP)
        self.incomplete({"pyproject.toml": '[project]\ndependencies = ["x"]\n[tool.uv.sources]\n'
                                           'x = {git = "https://example.org/x"}\n'}, SOURCE_GAP)

    # Lockfiles ---------------------------------------------------------------

    def test_empty_and_unreadable_lockfiles(self):
        manifest = {"dependencies": {"web-lib": "1.0.0"}}
        for lock in ("", "{}", '{"packages": {}}', npm_lock()):
            self.incomplete({"package.json": manifest, "package-lock.json": lock}, MISMATCH_GAP,
                            {"vulnerabilities.known_dependency"})
        self.incomplete({"pyproject.toml": '[project]\ndependencies = ["evil-lib==1.0.0"]\n', "poetry.lock": ""},
                        MISMATCH_GAP, {"malware.malicious_package"})
        self.incomplete({"Pipfile": '[packages]\nevil-lib = "==1.0.0"\n', "Pipfile.lock": "{}"},
                        MISMATCH_GAP, {"malware.malicious_package"})
        self.incomplete({"Cargo.toml": '[dependencies]\nevil-rs = "=1.0.0"\n', "Cargo.lock": ""},
                        MISMATCH_GAP, {"malware.malicious_package"})
        self.incomplete({"package-lock.json": {"packages": {"node_modules/x": {}}}}, DECLARATION_GAP)

    def test_incomplete_lockfiles(self):
        self.incomplete({"package.json": {"dependencies": {"a": "^1.0.0", "bad-fixture-pkg": "0.0.1"}},
                         "package-lock.json": npm_lock(a="1.0.0")}, MISMATCH_GAP, {"malware.malicious_package"})
        self.incomplete({"pyproject.toml": '[project]\ndependencies = ["a", "fixture-lib==1.2.0"]\n',
                         "poetry.lock": poetry_lock(a="1.0")}, MISMATCH_GAP, {"vulnerabilities.known_dependency"})
        self.incomplete({"Pipfile": '[packages]\na = "*"\n[dev-packages]\nevil-lib = "==1.0.0"\n',
                         "Pipfile.lock": {"default": {"a": {"version": "==1.0"}}}},
                        MISMATCH_GAP, {"malware.malicious_package"})
        self.incomplete({"Cargo.toml": '[dependencies]\nrust-lib = "1"\nevil-rs = "=1.0.0"\n',
                         "Cargo.lock": cargo_lock("rust-lib", "2.0.0").replace('"2.0.0"', '"1.5.0"')},
                        MISMATCH_GAP, {"malware.malicious_package"})

    def test_manifest_lockfile_mismatch(self):
        self.incomplete({"package.json": {"dependencies": {"web-lib": "^1.0.0"}},
                         "package-lock.json": npm_lock(**{"web-lib": "2.0.0"})},
                        MISMATCH_GAP, {"vulnerabilities.potential_exposure"})
        self.incomplete({"pyproject.toml": '[project]\ndependencies = ["safe-lib>=3"]\n',
                         "poetry.lock": poetry_lock(**{"safe-lib": "2.0"})}, MISMATCH_GAP)
        self.incomplete({"Pipfile": '[packages]\nsafe-lib = ">=3"\n',
                         "Pipfile.lock": {"default": {"safe-lib": {"version": "==2.0"}}}}, MISMATCH_GAP)
        self.incomplete({"Cargo.toml": '[dependencies]\nrust-lib = "2"\n',
                         "Cargo.lock": cargo_lock("rust-lib", "1.5.0")}, MISMATCH_GAP)

    def test_consistent_lockfiles(self):
        self.clean({"package.json": {"dependencies": {"web-lib": ">=1.0.0"}},
                    "package-lock.json": npm_lock(**{"web-lib": "2.0.0"})})
        self.clean({"package.json": {"name": "app"}, "package-lock.json": npm_lock()})
        self.clean({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nfixture-lib = "^1.0"\n',
                    "poetry.lock": poetry_lock(**{"fixture-lib": "1.5.0"})})
        self.clean({"Pipfile": '[[source]]\nurl = "https://pypi.org/simple"\n[packages]\nFixture_Lib = "*"\n',
                    "Pipfile.lock": {"_meta": {"sources": [{"url": "https://pypi.org/simple"}]},
                                     "default": {"fixture-lib": {"version": "==1.5.0"}}, "develop": {}}})
        self.clean({"Cargo.toml": '[package]\nname = "app"\n[dependencies]\nrust-lib = "1"\n',
                    "Cargo.lock": cargo_lock("rust-lib", "1.5.0", "app")})

    # Workspaces --------------------------------------------------------------

    def npm_workspace(self, member_spec="^2.0.0"):
        lock = {"packages": {
            "": {"name": "root", "workspaces": ["packages/*"]},
            "packages/one": {"name": "one", "version": "0.1.0"},
            "node_modules/one": {"resolved": "packages/one", "link": True},
            "node_modules/web-lib": npm_entry("web-lib", "2.1.0")}}
        return {"package.json": {"name": "root", "workspaces": ["packages/*"], "dependencies": {"one": "workspace:*"}},
                "packages/one/package.json": {"name": "one", "dependencies": {"web-lib": member_spec}},
                "package-lock.json": lock}

    def test_npm_workspace(self):
        self.clean(self.npm_workspace())
        self.incomplete(self.npm_workspace("1.0.0"), MISMATCH_GAP, {"vulnerabilities.known_dependency"})
        files = self.npm_workspace()
        del files["package-lock.json"]["packages"]["packages/one"]
        del files["package-lock.json"]["packages"]["node_modules/one"]
        files["package.json"]["dependencies"] = {}
        self.incomplete(files, MISMATCH_GAP)
        files = self.npm_workspace()
        files["examples/demo/package.json"] = {"dependencies": {"web-lib": "1.0.0"}}
        report = self.found(files, "vulnerabilities.known_dependency")
        self.assertEqual(report.findings[0].file, "examples/demo/package.json")

    def test_cargo_workspace(self):
        files = {"Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\nrust-lib = "1"\n',
                 "crates/one/Cargo.toml": '[package]\nname = "one"\n[dependencies]\nrust-lib = {workspace = true}\n',
                 "Cargo.lock": cargo_lock("rust-lib", "1.5.0", "one")}
        self.clean(files)
        files["crates/one/Cargo.toml"] += 'evil-rs = "=1.0.0"\n'
        self.incomplete(files, MISMATCH_GAP, {"malware.malicious_package"})
        files["crates/one/Cargo.toml"] = '[package]\nname = "two"\n'
        self.incomplete(files, MISMATCH_GAP)

    def test_python_workspace(self):
        files = {"pyproject.toml": '[project]\nname = "root"\ndependencies = ["one"]\n'
                                   '[tool.uv.sources]\none = {workspace = true}\n[tool.uv.workspace]\nmembers = ["libs/*"]\n',
                 "libs/one/pyproject.toml": '[project]\nname = "one"\ndependencies = ["safe-lib==2.0.0"]\n'}
        self.clean(files)
        del files["libs/one/pyproject.toml"]
        self.incomplete(files, SOURCE_GAP)

    # Dynamic dependencies ----------------------------------------------------

    def test_dynamic_python_dependencies(self):
        for body in ('[project]\nname = "a"\ndynamic = ["dependencies"]\n',
                     '[project]\nname = "a"\ndynamic = ["optional-dependencies"]\n',
                     '[tool.setuptools.dynamic]\ndependencies = {file = ["requirements.txt"]}\n',
                     '[dependency-groups]\ntest = [{include-group = "missing"}]\n'):
            self.incomplete({"pyproject.toml": body}, DECLARATION_GAP)
        self.incomplete({"pyproject.toml": '[project]\ndynamic = ["dependencies"]\n',
                         "poetry.lock": poetry_lock(**{"evil-lib": "1.0.0"})},
                        DECLARATION_GAP, {"malware.malicious_package"})
        self.clean({"pyproject.toml": '[project]\nname = "a"\ndynamic = ["version"]\n'})

    # Reporting ---------------------------------------------------------------

    def test_reporting_distinguishes_coverage(self):
        report = self.clean({"requirements.txt": "safe-lib==2.0.0\n"})
        notes = [n for c in report.checks for n in c.notes]
        self.assertIn("1 of 1 identified dependencies were checked against known vulnerabilities.", notes)
        self.assertIn("1 of 1 identified dependencies were checked against known malicious packages.", notes)
        report = self.incomplete({"requirements.txt": "fixture-lib==1.2.0\nevil-lib==1.0.0\n-r gone.txt\n"},
                                 DECLARATION_GAP, {"vulnerabilities.known_dependency", "malware.malicious_package"})
        self.assertEqual(len(report.high_risk_findings), 2)
        report = self.run_files({"requirements.txt": "fixture-lib\nevil-lib\n"})
        self.assertEqual({g.category for g in report.gaps if g.reason.startswith(REFERENCE_GAP)}, BOTH)
        self.assertEqual(report.findings, [])
