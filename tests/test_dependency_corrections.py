from helpers import FolderCase, rules
from repoguard.engine.model import Outcome
from repoguard.engine.vulnerabilities.discovery import DECLARATION_GAP, MISMATCH_GAP, SOURCE_GAP
import test_dependency_coverage as coverage
from test_dependency_coverage import CRATES, cargo_lock, npm_entry, npm_lock, poetry_lock

KNOWN = "vulnerabilities.known_dependency"
MALWARE = "malware.malicious_package"


def lock(**packages):
    return {"lockfileVersion": 3, "packages": packages}


def notes(report):
    return [n for c in report.checks for n in c.notes]


class DependencyCorrectionTests(FolderCase):
    setUp = coverage.DependencyCoverageTests.setUp
    run_files = coverage.DependencyCoverageTests.run_files
    incomplete = coverage.DependencyCoverageTests.incomplete
    clean = coverage.DependencyCoverageTests.clean
    found = coverage.DependencyCoverageTests.found

    # 1. npm overrides --------------------------------------------------------

    def test_npm_overrides_and_resolutions(self):
        self.found({"package.json": {"dependencies": {"a": "1.0.0"},
                                     "overrides": {"b": "npm:bad-fixture-pkg@0.0.1"}}}, MALWARE)
        self.found({"package.json": {"overrides": {"a": {".": "1.0.0", "web-lib": "1.0.0"}}}}, KNOWN)
        self.found({"package.json": {"overrides": {"web-lib@1": "1.0.0"}}}, KNOWN)
        self.found({"package.json": {"resolutions": {"**/web-lib": "1.0.0"}}}, KNOWN)
        self.found({"package.json": {"resolutions": {"a/@s/x": "1.0.0", "a/web-lib": "1.0.0"}}}, KNOWN)
        self.found({"package.json": {"pnpm": {"overrides": {"a>web-lib": "1.0.0"}}}}, KNOWN)
        self.found({"package.json": {"dependencies": {"web-lib": "1.0.0"}, "overrides": {"web-lib": "$web-lib"}}},
                   KNOWN)
        self.clean({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"b": "2.0.0", "a": "$a"}}})

    def test_unreadable_npm_overrides(self):
        for manifest in ({"overrides": ["x"]}, {"overrides": {"a": 1}}, {"overrides": {"a": "$missing"}},
                         {"resolutions": {"a": {"b": "1.0.0"}}}, {"resolutions": {"": "1.0.0"}},
                         {"pnpm": {"overrides": {"a": "-"}}}, {"pnpm": "x"}, {"pnpm": {"packageExtensions": {"a": {}}}}):
            self.incomplete({"package.json": manifest}, DECLARATION_GAP)
        self.incomplete({"package.json": {"overrides": {"a": "github:user/repo"}}}, SOURCE_GAP)

    def test_npm_overrides_with_lockfile(self):
        self.clean({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"web-lib": "2.0.0"}},
                    "package-lock.json": npm_lock(a="1.0.0", **{"web-lib": "2.0.0"})})
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"web-lib": "1.0.0"}},
                         "package-lock.json": npm_lock(a="1.0.0", **{"web-lib": "2.0.0"})}, MISMATCH_GAP, {KNOWN})

    # 2. uv workspace sources -------------------------------------------------

    def test_uv_workspace_sources_apply_to_members(self):
        root = '[project]\nname = "root"\n[tool.uv.workspace]\nmembers = ["libs/*"]\n[tool.uv.sources]\n'
        member = '[project]\nname = "one"\ndependencies = ["safe-lib==2.0.0"]\n'
        self.incomplete({"pyproject.toml": root + 'safe-lib = {git = "https://example.org/x"}\n',
                         "libs/one/pyproject.toml": member}, SOURCE_GAP)
        self.clean({"pyproject.toml": root + 'safe-lib = {path = "vendor/safe"}\n',
                    "libs/one/pyproject.toml": member,
                    "vendor/safe/pyproject.toml": '[project]\nname = "safe_lib"\n'})
        self.clean({"pyproject.toml": root + 'other = {git = "https://example.org/x"}\n',
                    "libs/one/pyproject.toml": member})
        self.clean({"pyproject.toml": root + 'safe-lib = {git = "https://example.org/x"}\n',
                    "tools/pyproject.toml": member})

    # 3. requirements options -------------------------------------------------

    def test_every_requirements_option_is_read(self):
        self.found({"requirements.txt": "--only-binary :all: -r other.txt\n", "other.txt": "evil-lib==1.0.0\n"},
                   MALWARE)
        self.incomplete({"requirements.txt": "--index-url https://pypi.org/simple --extra-index-url "
                                             "https://example.org/simple\n"}, SOURCE_GAP)
        self.clean({"requirements.txt": "--pre --index-url=https://pypi.org/simple --prefer-binary\n"
                                        "safe-lib==2.0.0 --hash=sha256:abc --config-settings a=b\n"})

    def test_unsupported_requirements_options(self):
        for line in ("safe-lib==2.0.0 --index-url https://example.org/simple",
                     "safe-lib==2.0.0 ; python_version > '3' -r other.txt",
                     "--pre stray", "-r", "--pre=1", "--index-url", "--trusted-host example.org",
                     "safe-lib==2.0.0 '--index-url' https://example.org"):
            self.incomplete({"requirements.txt": line + "\n", "other.txt": "safe-lib==2.0.0\n"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "evil-lib==1.0.0 --unknown\n"}, DECLARATION_GAP, {MALWARE})

    def test_constraint_files(self):
        self.clean({"requirements.txt": "-c limits.txt\nsafe-lib==2.0.0\n", "limits.txt": "safe-lib<3\n"})
        self.incomplete({"requirements.txt": "-c https://example.org/c.txt\n"}, SOURCE_GAP)
        self.incomplete({"requirements.txt": "-c gone.txt\n"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "-c limits.txt\n",
                         "limits.txt": "--extra-index-url https://example.org/simple\n"}, SOURCE_GAP)

    # 4. custom indexes -------------------------------------------------------

    def test_manifest_indexes(self):
        head = '[project]\nname = "app"\ndependencies = ["safe-lib==2.0.0"]\n'
        for body in ('[tool.uv]\nindex-url = "https://example.org/simple"\n',
                     '[tool.uv]\nextra-index-url = ["https://example.org/simple"]\n',
                     '[[tool.uv.index]]\nurl = "https://example.org/simple"\n',
                     '[tool.uv.pip]\nfind-links = ["wheels"]\n',
                     '[[tool.pdm.source]]\nname = "x"\nurl = "https://example.org/simple"\n',
                     '[[tool.poetry.source]]\nname = "x"\nurl = "https://example.org/simple"\n'
                     'priority = "supplemental"\n'):
            self.incomplete({"pyproject.toml": head + body}, SOURCE_GAP)
        self.clean({"pyproject.toml": head + '[[tool.uv.index]]\nurl = "https://pypi.org/simple"\n'})
        self.incomplete({"pyproject.toml": head + '[tool.uv]\noverride-dependencies = ["x==1"]\n'}, DECLARATION_GAP)

    def test_repository_registry_configuration(self):
        for name, body in ((".npmrc", "registry=https://example.org/\n"),
                           (".npmrc", "@scope:registry=https://example.org/\n"),
                           (".yarnrc", 'registry "https://example.org"\n'),
                           (".yarnrc.yml", 'npmRegistryServer: "https://example.org"\n'),
                           ("pip.conf", "[global]\nindex-url = https://example.org/simple\n"),
                           ("pip.ini", "[global]\nextra-index-url =\n    https://pypi.org/simple\n"
                                       "    https://example.org/simple\n"),
                           ("uv.toml", 'index-url = "https://example.org/simple"\n'),
                           ("pdm.toml", '[pypi]\nurl = "https://example.org/simple"\n'),
                           ("poetry.toml", '[repositories.x]\nurl = "https://example.org/simple"\n'),
                           (".cargo/config.toml", '[source.crates-io]\nreplace-with = "mirror"\n'),
                           (".cargo/config", '[registries.x]\nindex = "https://example.org"\n')):
            self.incomplete({name: body, "requirements.txt": "safe-lib==2.0.0\n"}, SOURCE_GAP)
        for name, body in ((".npmrc", "registry=https://registry.npmjs.org/\nsave-exact=true\n"),
                           ("pip.conf", "[global]\nindex-url = https://pypi.org/simple\ntimeout = 30\n"),
                           ("uv.toml", "native-tls = true\n"),
                           (".cargo/config.toml", "[build]\njobs = 2\n")):
            self.clean({name: body, "requirements.txt": "safe-lib==2.0.0\n"})
        self.incomplete({"uv.toml": "not toml"}, DECLARATION_GAP)

    # 5. npm lock sources -----------------------------------------------------

    def test_npm_lock_entries_need_matching_tarballs(self):
        report = self.incomplete({"package-lock.json": lock(**{"node_modules/web-lib": {"version": "1.0.0"}})},
                                 SOURCE_GAP, {KNOWN})
        self.assertIn("0 of 1 identified dependencies were checked against known vulnerabilities.", notes(report))
        for resolved, found in (("https://registry.npmjs.org/other/-/other-2.0.0.tgz", ()),
                                ("https://registry.npmjs.org/web-lib/-/web-lib-1.0.0.tgz", {KNOWN}),
                                ("https://registry.npmjs.org/web-lib", ())):
            self.incomplete({"package-lock.json": lock(**{"node_modules/web-lib": {
                "version": "2.0.0", "resolved": resolved}})}, SOURCE_GAP, found)
        self.clean({"package-lock.json": lock(**{"node_modules/@s/web": npm_entry("@s/web", "1.0.0")})})
        self.incomplete({"package-lock.json": {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0"}}}},
                        SOURCE_GAP)

    def test_bundled_npm_dependencies(self):
        child = {"version": "1.0.0", "inBundle": True}
        parent = npm_entry("a", "1.0.0", bundleDependencies=["b"])
        self.clean({"package-lock.json": lock(**{"node_modules/a": parent, "node_modules/a/node_modules/b": child})})
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": npm_entry("a", "1.0.0"),
                                                      "node_modules/a/node_modules/b": child})}, SOURCE_GAP)
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": {**parent, "resolved": None},
                                                      "node_modules/a/node_modules/b": child})}, SOURCE_GAP)
        self.incomplete({"package-lock.json": lock(**{"node_modules/b": child})}, SOURCE_GAP)

    # 6. local lock entries ---------------------------------------------------

    def test_local_lock_entries_need_manifests(self):
        self.incomplete({"Cargo.lock": '[[package]]\nname = "x"\nversion = "1.0.0"\n'}, MISMATCH_GAP)
        self.incomplete({"Cargo.toml": '[dependencies]\nrust-lib = "1"\n',
                         "Cargo.lock": cargo_lock("rust-lib", "1.5.0", "app")}, MISMATCH_GAP)
        self.incomplete({"package-lock.json": lock(**{"vendor/lib": {"version": "1.0.0"}})}, MISMATCH_GAP)
        self.incomplete({"package-lock.json": lock(**{"": {"name": "app"}})}, MISMATCH_GAP)
        self.incomplete({"package.json": {"name": "other"},
                         "package-lock.json": lock(**{"": {"name": "app"}})}, MISMATCH_GAP)
        self.clean({"vendor/lib/package.json": {"name": "lib"},
                    "package-lock.json": lock(**{"vendor/lib": {"name": "lib", "version": "1.0.0"}})})

    # 7. lockfile links -------------------------------------------------------

    def test_missing_transitive_npm_entries(self):
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": npm_entry(
            "a", "1.0.0", dependencies={"b": "^1.0.0"})})}, MISMATCH_GAP)
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": npm_entry(
            "a", "1.0.0", optionalDependencies={"b": "^1.0.0"})})}, MISMATCH_GAP)
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": npm_entry(
            "a", "1.0.0", dependencies={"b": "npm:web-lib@1.0.0"}), "node_modules/b": npm_entry("b", "1.0.0")})},
            MISMATCH_GAP)
        self.found({"package-lock.json": lock(**{
            "node_modules/a": npm_entry("a", "1.0.0", dependencies={"web-lib": "^1.0.0"}),
            "node_modules/a/node_modules/web-lib": npm_entry("web-lib", "1.0.0", dependencies={"a": "*"})})}, KNOWN)
        self.clean({"package-lock.json": lock(**{"node_modules/a": npm_entry(
            "a", "1.0.0", peerDependencies={"b": "*"}, peerDependenciesMeta={"b": {"optional": True}})})})
        v1 = {"lockfileVersion": 1, "dependencies": {"a": npm_entry("a", "1.0.0", requires={"b": "^1"})}}
        self.incomplete({"package-lock.json": v1}, MISMATCH_GAP)
        v1["dependencies"]["b"] = npm_entry("b", "1.0.0")
        self.clean({"package-lock.json": v1})

    def test_missing_transitive_python_and_cargo_entries(self):
        body = '[[package]]\nname = "a"\nversion = "1.0"\n[package.dependencies]\nSafe_Lib = ">=1"\n'
        self.incomplete({"poetry.lock": body}, MISMATCH_GAP)
        self.clean({"poetry.lock": body + poetry_lock(**{"safe-lib": "2.0"})})
        cargo = f'[[package]]\nname = "a"\nversion = "1.0.0"\n{CRATES}dependencies = ["rust-lib"]\n'
        self.incomplete({"Cargo.lock": cargo}, MISMATCH_GAP)
        self.found({"Cargo.lock": cargo + cargo_lock("rust-lib", "1.0.0")}, KNOWN)
        self.clean({"Pipfile.lock": {"default": {"safe-lib": {"version": "==2.0"}}}})

    # 8. reconciliation -------------------------------------------------------

    def test_each_npm_alias_needs_its_own_entry(self):
        manifest = {"dependencies": {"a": "npm:web-lib@^2.0.0", "b": "npm:web-lib@^2.0.0"}}
        entry = npm_entry("web-lib", "2.0.0", name="web-lib")
        self.incomplete({"package.json": manifest,
                         "package-lock.json": lock(**{"": {}, "node_modules/a": entry})}, MISMATCH_GAP)
        self.clean({"package.json": manifest,
                    "package-lock.json": lock(**{"": {}, "node_modules/a": entry, "node_modules/b": entry})})
        self.incomplete({"package.json": {"dependencies": {"a": "^1.0.0"}},
                         "package-lock.json": lock(**{"": {}, "node_modules/a": entry})}, MISMATCH_GAP)
        v1 = {"lockfileVersion": 1, "dependencies": {
            "a": {**npm_entry("web-lib", "2.0.0"), "version": "npm:web-lib@2.0.0"}}}
        self.incomplete({"package.json": manifest, "package-lock.json": v1}, MISMATCH_GAP)
        v1["dependencies"]["b"] = v1["dependencies"]["a"]
        self.clean({"package.json": manifest, "package-lock.json": v1})

    def test_cargo_direct_dependencies(self):
        manifest = '[package]\nname = "app"\n[dependencies]\nrust-lib = "1"\n'
        hidden = ('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["other"]\n'
                  f'[[package]]\nname = "other"\nversion = "1.0.0"\n{CRATES}dependencies = ["rust-lib"]\n'
                  + cargo_lock("rust-lib", "1.5.0"))
        self.incomplete({"Cargo.toml": manifest, "Cargo.lock": hidden}, MISMATCH_GAP,
                        {"vulnerabilities.potential_exposure"})
        both = ('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["rust-lib 1.5.0", "other"]\n'
                f'[[package]]\nname = "other"\nversion = "1.0.0"\n{CRATES}dependencies = ["rust-lib 2.0.0"]\n'
                + cargo_lock("rust-lib", "1.5.0") + cargo_lock("rust-lib", "2.0.0"))
        self.clean({"Cargo.toml": manifest, "Cargo.lock": both})
        self.incomplete({"Cargo.toml": manifest, "Cargo.lock": cargo_lock("rust-lib", "1.5.0")}, MISMATCH_GAP,
                        {"vulnerabilities.potential_exposure"})

    def test_poetry_direct_dependencies(self):
        manifest = '[project]\nname = "app"\ndependencies = ["safe-lib>=2"]\n'
        two = poetry_lock(**{"safe-lib": "2.0"}).replace("[metadata]", '[[package]]\nname = "safe-lib"\n'
                                                                      'version = "1.8"\n[metadata]')
        self.incomplete({"pyproject.toml": manifest, "poetry.lock": two}, MISMATCH_GAP)
        self.clean({"pyproject.toml": manifest, "poetry.lock": poetry_lock(**{"safe-lib": "2.0"})})

    # 9. local Python projects ------------------------------------------------

    def test_local_python_projects_need_metadata(self):
        self.incomplete({"requirements.txt": "-e ./lib\n", "lib/pyproject.toml": "[tool.black]\nline-length = 80\n"},
                        SOURCE_GAP)
        self.incomplete({"requirements.txt": "-e ./lib\n", "lib/pyproject.toml": '[project]\nversion = "1"\n'},
                        SOURCE_GAP)
        self.incomplete({"requirements.txt": "lib @ ./lib\n", "lib/pyproject.toml": '[project]\nname = "other"\n'},
                        SOURCE_GAP)
        self.clean({"requirements.txt": "my_lib @ ./lib\n", "lib/pyproject.toml": '[project]\nname = "my-lib"\n'})
        self.clean({"requirements.txt": "-e ./lib\n", "lib/pyproject.toml": '[tool.poetry]\nname = "lib"\n'})

    # 12. bare directory names ------------------------------------------------

    def test_bare_directory_names(self):
        self.incomplete({"requirements.txt": "vendor\n", "vendor/x.txt": "x\n"}, SOURCE_GAP)
        self.incomplete({"app/requirements.txt": "vendor\n", "app/vendor/x.txt": "x\n"}, SOURCE_GAP)
        self.clean({"requirements.txt": "vendor\n", "other/x.txt": "x\n"})
        self.clean({"requirements.txt": "vendor==1.0\n", "vendor/x.txt": "x\n"})

    # 13. unreadable versions -------------------------------------------------

    def test_unreadable_versions_are_incomplete(self):
        report = self.incomplete({"package-lock.json": npm_lock(a="latest")}, DECLARATION_GAP)
        self.assertIn("0 of 1 identified dependencies were checked against known vulnerabilities.", notes(report))
        self.assertIn("0 of 1 identified dependencies were checked against known malicious packages.", notes(report))
        self.incomplete({"poetry.lock": poetry_lock(a="nightly")}, DECLARATION_GAP)
        self.incomplete({"Cargo.lock": cargo_lock("a", "nightly")}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "a==nightly\n"}, DECLARATION_GAP)
        self.incomplete({"package.json": {"dependencies": {"a": "latest"}}}, DECLARATION_GAP)
        self.incomplete({"pyproject.toml": "[tool.poetry.dependencies]\na = 1\n"}, DECLARATION_GAP)
        self.clean({"requirements.txt": "a\nb>=1.0,<2\n"})

    # 14. outdated reference data ---------------------------------------------

    def test_outdated_data_is_not_counted_as_checked(self):
        self.ref = self.reference(age_days=400)
        report = self.run_files({"requirements.txt": "fixture-lib==1.2.0\n"})
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(rules(report), {KNOWN})
        self.assertIn("0 of 1 identified dependencies were checked against known vulnerabilities.", notes(report))
        self.assertIn("0 of 1 identified dependencies were checked against known malicious packages.", notes(report))

    # 15. Cargo names ---------------------------------------------------------

    def test_cargo_name_variants(self):
        self.found({"Cargo.lock": cargo_lock("evil_rs", "1.0.0")}, MALWARE)
        self.found({"Cargo.lock": cargo_lock("Rust_Lib", "1.0.0")}, KNOWN)
        self.incomplete({"Cargo.toml": '[dependencies]\nevil_rs = "=1.0.0"\n', "Cargo.lock": ""},
                        MISMATCH_GAP, {MALWARE})
        self.clean({"Cargo.lock": cargo_lock("other_rs", "1.0.0")})

    # 16. workspace patterns --------------------------------------------------

    def test_unreadable_workspace_patterns(self):
        for patterns in (["packages/{a,b}"], ["packages/*", "!packages/[ab]"], [1], "packages/*", ["../x"]):
            self.incomplete({"package.json": {"workspaces": patterns}}, DECLARATION_GAP)
        self.incomplete({"Cargo.toml": '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/{a,b}"]\n',
                         "Cargo.lock": cargo_lock("rust-lib", "1.5.0")}, DECLARATION_GAP)
        self.incomplete({"pyproject.toml": '[project]\nname = "r"\n[tool.uv.workspace]\nmembers = ["l/{a,b}"]\n'},
                        DECLARATION_GAP)
        self.clean({"package.json": {"workspaces": ["packages/*", "!packages/skip"]}})
