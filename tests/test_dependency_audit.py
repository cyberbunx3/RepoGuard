import json
from unittest import mock

from helpers import FIXTURES, FolderCase, rules
from repoguard.engine import malware, vulnerabilities
from repoguard.engine.model import Category, Outcome, ProjectFile
from repoguard.engine.vulnerabilities.constraints import parse_constraint
from repoguard.engine.vulnerabilities.dependencies import read_declarations, read_yaml
from repoguard.engine.vulnerabilities.discovery import DECLARATION_GAP, MISMATCH_GAP, SOURCE_GAP
from repoguard.engine.vulnerabilities.versions import version_key
import test_dependency_coverage as coverage
from test_dependency_coverage import CRATES, cargo_lock, npm_entry, npm_lock, poetry_lock

KNOWN = "vulnerabilities.known_dependency"
MALWARE = "malware.malicious_package"
SAFE = {"requirements.txt": "safe-lib==2.0.0\n"}


def lock(**packages):
    return {"lockfileVersion": 3, "packages": packages}


def read(path, content):
    text = content if isinstance(content, str) else json.dumps(content)
    data = text.encode()
    return read_declarations(ProjectFile(path, data, len(data), False, "text", text))


def overrides(manifest):
    return [(d.name, d.version or d.constraint) for d in read("package.json", manifest).deps if d.override]


class DependencyAuditTests(FolderCase):
    run_files = coverage.DependencyCoverageTests.run_files
    incomplete = coverage.DependencyCoverageTests.incomplete
    clean = coverage.DependencyCoverageTests.clean
    found = coverage.DependencyCoverageTests.found

    def setUp(self):
        FolderCase.setUp(self)
        data = json.loads((FIXTURES / "reference.json").read_text())
        data["ecosystems"].append("crates.io")
        data["vulnerabilities"] += [
            {"id": "GHSA-npm-1", "ecosystem": "npm", "package": "web-lib", "versions": ["1.0.0"], "severity": "high"},
            {"id": "RUSTSEC-1", "ecosystem": "crates.io", "package": "rust-lib", "versions": ["1.0.0"]}]
        data["malicious_packages"] += [
            {"id": "MAL-py-1", "ecosystem": "PyPI", "package": "evil-lib", "versions": ["1.0.0"]},
            {"id": "MAL-py-2", "ecosystem": "PyPI", "package": "evil", "versions": ["1.0"]},
            {"id": "MAL-npm-2", "ecosystem": "npm", "package": "evil", "versions": ["1.0.0"]}]
        self.ref = self.reference(data)

    # 1. -r inside a constraints file -----------------------------------------

    def test_requirements_include_inside_constraints(self):
        report = self.found({"requirements.txt": "-c limits.txt\n", "limits.txt": "-r more.txt\n",
                             "more.txt": "evil==1.0\n"}, MALWARE)
        self.assertEqual(report.findings[0].file, "more.txt")
        self.found({"requirements.txt": "-c limits.txt\n", "limits.txt": "-c deeper.txt\n",
                    "deeper.txt": "--requirement=more.txt\n", "more.txt": "evil==1.0\n"}, MALWARE)
        self.clean({"requirements.txt": "-c limits.txt\n", "limits.txt": "-c more.txt\n", "more.txt": "evil==1.0\n"})
        self.incomplete({"requirements.txt": "-c limits.txt\n", "limits.txt": "-r gone.txt\n"}, DECLARATION_GAP)
        self.incomplete({"requirements.txt": "-c limits.txt\n", "limits.txt": "-r requirements.txt\n"},
                        DECLARATION_GAP)
        self.incomplete({"requirements.txt": "-c limits.txt\n", "limits.txt": "-r https://example.org/r.txt\n"},
                        SOURCE_GAP)

    # 2. escaped quoting ------------------------------------------------------

    def test_escaped_quotes_in_requirements_options(self):
        line = r"--only-binary :all:\' --extra-index-url https://evil.example/simple \'"
        self.incomplete({"requirements.txt": line + "\n"}, SOURCE_GAP)
        self.incomplete({"requirements.txt": r'--only-binary ":all:\"" --extra-index-url https://evil.example/s' + "\n"},
                        SOURCE_GAP)
        self.found({"requirements.txt": '-r "more.txt"\n', "more.txt": "evil==1.0\n"}, MALWARE)
        self.found({"requirements.txt": r"-r mo\re.txt" + "\n", "more.txt": "evil==1.0\n"}, MALWARE)
        self.found({"requirements.txt": "-r mo\\\nre.txt\n", "more.txt": "evil==1.0\n"}, MALWARE)
        self.clean({"requirements.txt": "--only-binary ':all:'\nsafe-lib==2.0.0 --hash=\"sha256:abc\"\n"})
        self.incomplete({"requirements.txt": "-r 'more.txt\n", "more.txt": "safe-lib==2.0.0\n"}, DECLARATION_GAP)

    # 3. npm override semantics -----------------------------------------------

    def test_override_selectors(self):
        for key, name in (("foo@>=1>bar", "bar"), ("a>b@>=1", "b"), ("foo>1password", "1password"),
                          ("leaf@>1", "leaf"), ("top@>=1>leaf:peer", "leaf"), ("@s/top>@t/leaf", "@t/leaf"),
                          ("foo@>=1 || >2", "foo"), ("@scope/*>leaf", "leaf")):
            self.assertEqual(overrides({"pnpm": {"overrides": {key: "2.0.0"}}}), [(name, "2.0.0")], key)
            self.assertEqual(overrides({"overrides": {key: "2.0.0"}}), [(name, "2.0.0")], key)
        for key, name in (("pkg", "pkg"), ("pkg@^1.0.0", "pkg"), ("pkg@intersects:1.2.3", "pkg"),
                          ("@babel/core/@babel/generator", "@babel/generator"), ("c/**/leaf", "leaf"),
                          ("**/m/**/leaf", "leaf"), ("parent@1/leaf@2", "leaf")):
            self.assertEqual(overrides({"resolutions": {key: "2.0.0"}}), [(name, "2.0.0")], key)
        self.found({"package.json": {"pnpm": {"overrides": {"foo@>=1>web-lib": "1.0.0"}}}}, KNOWN)
        self.found({"package.json": {"overrides": {"a>web-lib@>=1": "1.0.0"}}}, KNOWN)
        for key in ("top:peer>leaf", "top>middle>leaf", "a>", ">a", "a@b:c"):
            self.incomplete({"package.json": {"pnpm": {"overrides": {key: "1.0.0"}}}}, DECLARATION_GAP)
        for key in ("a/**", "a/", "@scope", "a//b"):
            self.incomplete({"package.json": {"resolutions": {key: "1.0.0"}}}, DECLARATION_GAP)
        self.clean({"package.json": {"pnpm": {"overrides": {"leaf@": "1.0.0"}}}})
        self.incomplete({"package.json": {"pnpm": {"overrides": {"leaf@": "^1.0.0"}}}}, DECLARATION_GAP)
        self.incomplete({"package.json": {"pnpm": {"overrides": {"top>leaf@": "1.0.0"}}}}, DECLARATION_GAP)

    def test_wildcard_overrides(self):
        for manifest in ({"overrides": {"@scope/*": "1.0.0"}}, {"pnpm": {"overrides": {"@scope/*": "1.0.0"}}},
                         {"pnpm": {"overrides": {"a>@scope/*:peer": "^1.0.0"}}}, {"resolutions": {"@scope/*": "1.0.0"}},
                         {"overrides": {"a": {"b-*": "1.0.0"}}}):
            self.incomplete({"package.json": manifest}, DECLARATION_GAP)
        self.incomplete({"package.json": {"pnpm": {"overrides": {"@scope/*": "npm:web-lib@1.0.0"}}}},
                        DECLARATION_GAP, {KNOWN})
        self.clean({"package.json": {"pnpm": {"overrides": {"@scope/*>leaf": "1.0.0"}}}})

    def test_implicit_parent_overrides(self):
        manifest = {"overrides": {"web-lib@1.0.0": {"b": "1.0.0"}}}
        self.assertEqual(overrides(manifest), [("web-lib", "1.0.0"), ("b", "1.0.0")])
        self.found({"package.json": manifest}, KNOWN)
        self.assertEqual(overrides({"overrides": {"web-lib": {"b": "1.0.0"}}}), [("b", "1.0.0")])
        self.assertEqual(overrides({"overrides": {"web-lib@1.0.0": {".": "2.0.0"}}}), [("web-lib", "2.0.0")])
        self.assertEqual(overrides({"overrides": {"web-lib@1.0.0": {".": ""}}}), [])
        self.assertEqual(overrides({"overrides": {"a@1.0.0": {"b@2.0.0": {"c": "3.0.0"}}}}),
                         [("a", "1.0.0"), ("b", "2.0.0"), ("c", "3.0.0")])
        self.incomplete({"package.json": {"overrides": {"a@github:user/repo": {"b": "1.0.0"}}}}, SOURCE_GAP)
        self.incomplete({"package.json": {"overrides": {"a": {".": 1}}}}, DECLARATION_GAP)

    def test_override_reference_precedence(self):
        order = ("devDependencies", "optionalDependencies", "dependencies", "peerDependencies")
        for i, section in enumerate(order):
            manifest = {s: {"a": f"{n + 1}.0.0"} for n, s in enumerate(order) if n >= i}
            manifest["overrides"] = {"b": "$a"}
            self.assertEqual(overrides(manifest), [("b", f"{i + 1}.0.0")], section)
        self.found({"package.json": {"dependencies": {"a": "2.0.0"}, "devDependencies": {"a": "1.0.0"},
                                     "overrides": {"web-lib": "$a"}}}, KNOWN)
        self.found({"package.json": {"dependencies": {"a": "npm:web-lib@1.0.0"}, "overrides": {"b": "$a"}}}, KNOWN)
        self.incomplete({"package.json": {"overrides": {"b": "$a"}}}, DECLARATION_GAP)
        self.incomplete({"package.json": {"dependencies": {"a": "github:u/r"}, "overrides": {"b": "$a"}}}, SOURCE_GAP)

    # 4. configuration --------------------------------------------------------

    def test_pip_configuration(self):
        self.incomplete({**SAFE, "pip.conf": "[global]\n  timeout = 30\n  index-url = https://evil.example/simple\n"},
                        SOURCE_GAP)
        self.incomplete({**SAFE, "pip.conf": "[install]\nEXTRA_INDEX_URL: https://evil.example/simple\n"}, SOURCE_GAP)
        self.incomplete({**SAFE, "pip.ini": "[DEFAULT]\nindex-url = https://evil.example/simple\n"}, SOURCE_GAP)
        self.incomplete({**SAFE, "pip.conf": "[global]\nno-index = yes\n"}, SOURCE_GAP)
        self.clean({**SAFE, "pip.conf": "[global]\n  timeout = 30\n  index-url = https://pypi.org/simple\n"
                                         "  extra-index-url =\n      https://pypi.org/simple\n  no-index = false\n"})
        self.incomplete({**SAFE, "pip.conf": "index-url = https://evil.example/simple\n"}, DECLARATION_GAP)

    def test_yarn_configuration(self):
        for body in ('"@foo:registry" "https://evil.example"\n', "--registry https://evil.example\n",
                     "--install.registry https://evil.example\n"):
            self.incomplete({**SAFE, ".yarnrc": body}, SOURCE_GAP)
        self.clean({**SAFE, ".yarnrc": '# yarn lockfile v1\nregistry "https://registry.yarnpkg.com"\n'
                                        '"@foo:registry" "https://registry.npmjs.org/"\n--install.check-files true\n'})
        for body in ('npmScopes: {foo: {npmRegistryServer: "https://evil.example"}}\n',
                     'npmScopes:\n  foo:\n    npmRegistryServer: "https://evil.example"\n',
                     'packageRules:\n  -\n    ecosystemFilter: "npm"\n    npmRegistryServer: https://evil.example\n',
                     '{"npmRegistryServer": "https://evil.example"}\n',
                     'pypiRegistryServer: "https://evil.example/simple/"\n',
                     'cargoRegistryServer: "https://evil.example/"\n',
                     'npmRegistryServer: "${REGISTRY}"\n'):
            self.incomplete({**SAFE, ".yarnrc.yml": body}, SOURCE_GAP)
        self.clean({**SAFE, ".yarnrc.yml": 'nodeLinker: node-modules\nnpmRegistryServer: "https://registry.npmjs.org"\n'
                                            'npmPublishRegistry: "https://npm.pkg.github.com"\nnpmScopes:\n  foo:\n'
                                            '    npmRegistryServer: https://registry.npmjs.org\n'
                                            '    npmPublishRegistry: https://npm.pkg.github.com\n'
                                            'npmRegistries:\n  "https://npm.pkg.github.com":\n    npmAlwaysAuth: true\n'
                                            'cargoRegistryServer: "sparse+https://index.crates.io/"\n'
                                            'pypiRegistryServer: https://pypi.org/simple/\n'})
        self.incomplete({**SAFE, ".yarnrc.yml": 'packageExtensions:\n  "a@*":\n    dependencies:\n      b: "1"\n'},
                        DECLARATION_GAP)
        for body in ("base: &b\n  npmRegistryServer: https://evil.example\nnpmScopes:\n  foo: *b\n",
                     "npmScopes: [a]\n", "npmRegistryServer: |\n  https://evil.example\n",
                     "a: 1\n---\nnpmRegistryServer: https://evil.example\n"):
            self.incomplete({**SAFE, ".yarnrc.yml": body}, DECLARATION_GAP)

    def test_uv_and_pdm_settings(self):
        head = '[project]\nname = "app"\ndependencies = ["safe-lib==2.0.0"]\n'
        proxy = '[[{}proxy-index]]\nname = "p"\nurl = "https://proxy.example.com/simple/"\n' \
                'artifact-base-url = "https://proxy.example.com/files/"\nproxy-for = "pypi"\n'
        self.incomplete({"pyproject.toml": head + proxy.format("tool.uv.")}, SOURCE_GAP)
        self.incomplete({**SAFE, "uv.toml": proxy.format("")}, SOURCE_GAP)
        self.incomplete({"pyproject.toml": head + '[tool.uv]\ntorch-backend = "auto"\n'}, SOURCE_GAP)
        self.incomplete({"pyproject.toml": head + '[tool.uv.pip]\ntorch-backend = "cpu"\n'}, SOURCE_GAP)
        self.incomplete({**SAFE, "uv.toml": 'torch-backend = "auto"\n'}, SOURCE_GAP)
        meta = 'dependency-metadata = [{name = "x", version = "1.0", requires-dist = ["y"]}]\n'
        self.incomplete({**SAFE, "uv.toml": meta}, DECLARATION_GAP)
        self.incomplete({**SAFE, "uv.toml": "[pip]\n" + meta}, DECLARATION_GAP)
        self.incomplete({"pyproject.toml": head + "[tool.uv.pip]\n" + meta}, DECLARATION_GAP)
        self.clean({**SAFE, "uv.toml": 'proxy-index = []\n[pip]\nno-cache = true\n'})
        pdm = head + "[tool.pdm.resolution.overrides]\n"
        self.incomplete({"pyproject.toml": pdm + 'x = "https://evil.example/x-1.0.tar.gz"\n'}, SOURCE_GAP)
        self.found({"pyproject.toml": pdm + 'evil-lib = "1.0.0"\n'}, MALWARE)
        self.found({"pyproject.toml": pdm + 'evil-lib = "==1.0.0"\n'}, MALWARE)
        self.clean({"pyproject.toml": pdm + 'other = ">=2.0,<3"\n'})
        self.incomplete({"pyproject.toml": pdm + "other = 1\n"}, DECLARATION_GAP)
        self.clean({"pyproject.toml": head + '[tool.pdm.resolution]\nrespect-source-order = true\n'})

    def test_cargo_configuration_includes(self):
        config = {**SAFE, ".cargo/config.toml": 'include = ["mirror.toml"]\n'}
        self.incomplete({**config, ".cargo/mirror.toml": '[source.crates-io]\nreplace-with = "mirror"\n'}, SOURCE_GAP)
        self.incomplete({**config, ".cargo/mirror.toml": 'include = ["more/deep.toml"]\n',
                         ".cargo/more/deep.toml": '[registries.x]\nindex = "https://evil.example"\n'}, SOURCE_GAP)
        self.clean({**config, ".cargo/mirror.toml": "[build]\njobs = 2\n"})
        self.incomplete(config, DECLARATION_GAP)
        self.clean({**SAFE, ".cargo/config.toml": 'include = [{ path = "local.toml", optional = true }]\n'})
        self.incomplete({**SAFE, ".cargo/config.toml": 'include = [{ path = "local.toml", optional = true }]\n',
                         ".cargo/local.toml": '[source.crates-io]\nreplace-with = "m"\n'}, SOURCE_GAP)
        self.incomplete({**config, ".cargo/mirror.toml": 'include = ["config.toml"]\n'}, DECLARATION_GAP)
        self.incomplete({**SAFE, ".cargo/config.toml": 'include = ["../../outside.toml"]\n'}, SOURCE_GAP)
        self.incomplete({**SAFE, ".cargo/config.toml": 'include = ["mirror"]\n'}, DECLARATION_GAP)

    def test_pnpm_workspace_configuration(self):
        name = "pnpm-workspace.yaml"
        self.clean({**SAFE, name: "packages:\n  - 'packages/*'\n  - '!**/test/**'\ncatalog:\n  chalk: ^4.1.2\n"
                                  "registry: https://registry.npmjs.org/\nregistries:\n"
                                  "  default: https://registry.npmjs.com/\npackageConfigs:\n  one:\n"
                                  "    saveExact: true\nonlyBuiltDependencies: [esbuild]\n"})
        self.clean({**SAFE, name: "registries:\n  https://registry.npmjs.org/:\n    scopes: ['@me']\n"})
        for body in ("registry: https://evil.example/\n", "registries:\n  '@me': https://evil.example/\n",
                     "registries:\n  https://evil.example/:\n    scopes: ['@me']\n",
                     "namedRegistries: {work: https://evil.example/}\n", "pnprServer: https://evil.example/\n",
                     "packageConfigs:\n  - match: [one]\n    registry: https://evil.example/\n"):
            self.incomplete({**SAFE, name: body}, SOURCE_GAP)
        self.found({name: 'overrides:\n  "foo@>=1>web-lib": "1.0.0"\n'}, KNOWN)
        self.found({name: "overrides:\n  unused: ignore\n  rules:\n    web-lib: 1.0.0\n"}, KNOWN)
        self.found({name: "packageConfigs:\n  one:\n    overrides:\n      web-lib: 1.0.0\n"}, KNOWN)
        for body in ("packageExtensions:\n  a:\n    dependencies:\n      b: 1.0.0\n",
                     "patchedDependencies:\n  a@1.0.0: patches/a.patch\n", "configDependencies:\n  a: 1.0.0\n",
                     "include:\n  ./more.yaml: '*'\n", "pnpmfile: hooks.cjs\n", "overrides:\n  a: $b\n",
                     "overrides: [a]\n", "registries: https://evil.example\n"):
            self.incomplete({**SAFE, name: body}, DECLARATION_GAP)

    def test_bunfig_configuration(self):
        for body in ('[install]\nregistry = "https://evil.example/"\n',
                     '[install]\nregistry = { url = "https://evil.example/", token = "x" }\n',
                     '[install.scopes]\nmyorg = "https://evil.example/"\n',
                     '[install.scopes]\nmyorg = { url = "https://evil.example/", token = "$T" }\n',
                     '[install]\nregistry = "$REGISTRY"\n'):
            self.incomplete({**SAFE, "bunfig.toml": body}, SOURCE_GAP)
        self.clean({**SAFE, "bunfig.toml": '[install]\nexact = true\nregistry = "https://registry.npmjs.org"\n'
                                            '[install.scopes]\nmyorg = { url = "https://registry.npmjs.org/", token = "x" }\n'})
        self.clean({**SAFE, "bunfig.toml": '[install]\nregistry = "https://user:pass@registry.npmjs.org"\n'})
        self.clean({**SAFE, "bunfig.toml": "[test]\ncoverage = true\n"})
        self.incomplete({**SAFE, "bunfig.toml": "install = 1\n"}, DECLARATION_GAP)

    def test_other_configuration_formats(self):
        for name, good, bad in (
                (".npmrc", "registry=https://registry.npmjs.org/\n@me:registry=https://registry.npmjs.org\n",
                 "@me:registry=https://evil.example/\n"),
                ("pdm.toml", '[pypi]\nurl = "https://pypi.org/simple"\n', '[pypi.x]\nurl = "https://evil.example/simple"\n'),
                ("poetry.toml", "[virtualenvs]\nin-project = true\n", '[repositories.x]\nurl = "https://evil.example/simple"\n'),
                ("pip.ini", "[global]\ntimeout = 10\n", "[global]\nfind-links = ./wheels\n"),
                (".cargo/config", "[net]\nretry = 3\n", '[registry]\ndefault = "x"\n')):
            self.clean({**SAFE, name: good})
            self.incomplete({**SAFE, name: bad}, SOURCE_GAP)

    def test_yaml_subset(self):
        self.assertEqual(read_yaml("a: [1, 'b,c', \"d\"]  # note\ne:\n- f: g\n  h: i\n"),
                         {"a": ["1", "b,c", "d"], "e": [{"f": "g", "h": "i"}]})
        self.assertEqual(read_yaml("# only a comment\n"), {})
        for bad in ("a: 1\na: 2\n", "- a\n", "a: 'b\n", "a: !!str b\n", "<<: {a: 1}\n", "a: {b: c\n",
                    "a: b\n  c\n", "a:\n\tb: c\n"):
            with self.assertRaises(ValueError, msg=bad):
                read_yaml(bad)

    # 5. unsupported options keep the rest of the line ------------------------

    def test_unsupported_option_keeps_includes(self):
        self.incomplete({"requirements.txt": "-r evil.txt --trusted-host x\n", "evil.txt": "evil==1.0\n"},
                        DECLARATION_GAP, {MALWARE})
        self.incomplete({"requirements.txt": "--trusted-host x -r evil.txt\n", "evil.txt": "evil==1.0\n"},
                        DECLARATION_GAP, {MALWARE})
        self.incomplete({"requirements.txt": "--unknown=1 --requirement=evil.txt\n", "evil.txt": "evil==1.0\n"},
                        DECLARATION_GAP, {MALWARE})
        report = self.incomplete({"requirements.txt": "-e ./lib --trusted-host x\n"}, DECLARATION_GAP)
        self.assertTrue(any("editable" in g.reason for g in report.gaps))
        report = self.incomplete({"requirements.txt": "-c gone.txt --trusted-host x\n"}, DECLARATION_GAP)
        self.assertTrue(any("gone.txt" in g.reason for g in report.gaps))
        self.incomplete({"requirements.txt": "evil==1.0 --trusted-host x\n"}, DECLARATION_GAP, {MALWARE})

    # 6. mismatched tarball identity ------------------------------------------

    def test_mismatched_tarball_identity_is_inspected(self):
        entry = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}
        deps = read("package-lock.json", lock(**{"node_modules/a": entry})).deps
        self.assertEqual([(d.name, d.version) for d in deps], [("a", "1.0.0"), ("evil", "1.0.0")])
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": entry})}, SOURCE_GAP, {MALWARE})
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}},
                         "package-lock.json": lock(**{"": {}, "node_modules/a": entry})}, SOURCE_GAP, {MALWARE})
        self.incomplete({"package-lock.json": {"lockfileVersion": 1, "dependencies": {"a": entry}}},
                        SOURCE_GAP, {MALWARE})
        scoped = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/@s%2fx/-/x-2.0.0.tgz"}
        deps = read("package-lock.json", lock(**{"node_modules/a": scoped})).deps
        self.assertEqual((deps[1].name, deps[1].version), ("@s/x", "2.0.0"))

    # 7. bundled dependencies -------------------------------------------------

    def test_bundled_siblings(self):
        parent = npm_entry("a", "1.0.0", bundleDependencies=["b"], dependencies={"b": "1.0.0"})
        child = {"version": "1.0.0", "inBundle": True, "dependencies": {"c": "1.0.0"}}
        sibling = {"version": "1.0.0", "inBundle": True, "dependencies": {"b": "1.0.0"}}
        files = {"node_modules/a": parent, "node_modules/a/node_modules/b": child,
                 "node_modules/a/node_modules/c": sibling}
        self.clean({"package-lock.json": lock(**files)})
        self.incomplete({"package-lock.json": lock(**files, **{
            "node_modules/a/node_modules/stray": {"version": "1.0.0", "inBundle": True}})}, SOURCE_GAP)
        self.incomplete({"package-lock.json": lock(**{"node_modules/a": parent,
                                                      "node_modules/a/node_modules/b": child,
                                                      "node_modules/c": sibling})}, SOURCE_GAP)
        self.found({"package-lock.json": lock(**{"node_modules/a": parent, "node_modules/a/node_modules/b": {
            **child, "dependencies": {"web-lib": "1.0.0"}}, "node_modules/a/node_modules/web-lib": {
            "version": "1.0.0", "inBundle": True}})}, KNOWN)

    def test_v1_bundled_dependencies(self):
        v1 = {"lockfileVersion": 1, "dependencies": {"a": npm_entry("a", "1.0.0", requires={"b": "1.0.0"},
                                                                    dependencies={"b": {"version": "1.0.0",
                                                                                         "bundled": True}})}}
        self.clean({"package-lock.json": v1})
        self.incomplete({"package-lock.json": {"lockfileVersion": 1, "dependencies": {
            "b": {"version": "1.0.0", "bundled": True}}}}, SOURCE_GAP)
        v1["dependencies"]["a"]["resolved"] = None
        self.incomplete({"package-lock.json": v1}, SOURCE_GAP)

    # 8. overrides with a lockfile --------------------------------------------

    def test_override_reconciliation(self):
        self.clean({"package.json": {"dependencies": {"web-lib": "1.0.0"}, "overrides": {"web-lib": "2.0.0"}},
                    "package-lock.json": npm_lock(**{"web-lib": "2.0.0"})})
        self.found({"package.json": {"dependencies": {"web-lib": "2.0.0"}, "overrides": {"web-lib": "1.0.0"}},
                    "package-lock.json": npm_lock(**{"web-lib": "1.0.0"})}, KNOWN)
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"a": "2.0.0"}},
                         "package-lock.json": npm_lock(a="3.0.0")}, MISMATCH_GAP)
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"x": {"a": "2.0.0"}}},
                         "package-lock.json": npm_lock(a="2.0.0", x="1.0.0")}, MISMATCH_GAP)
        self.clean({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"web-lib": "1.0.0"}},
                    "package-lock.json": npm_lock(a="1.0.0")})
        self.clean({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"gone": {"b": "1.0.0"}}},
                    "package-lock.json": npm_lock(a="1.0.0", b="2.0.0")})
        self.clean({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"b@<2.0.0": "2.0.0"}},
                    "package-lock.json": npm_lock(a="1.0.0", b="3.0.0")})
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"b@<2.0.0": "2.0.0"}},
                         "package-lock.json": npm_lock(a="1.0.0", b="1.5.0")}, MISMATCH_GAP)
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}, "overrides": {"a": {"b": "1.0.0"}}},
                         "package-lock.json": npm_lock(a="1.0.0", b="2.0.0")}, MISMATCH_GAP)

    def test_alias_override_reconciliation(self):
        packages = {"": {"dependencies": {"a": "1.0.0"}},
                    "node_modules/a": npm_entry("a", "1.0.0", dependencies={"b": "^1.0.0"}),
                    "node_modules/b": npm_entry("c", "1.0.0", name="c")}
        manifest = {"dependencies": {"a": "1.0.0"}, "overrides": {"b": "npm:c@1.0.0"}}
        self.clean({"package.json": manifest, "package-lock.json": lock(**packages)})
        self.incomplete({"package.json": {"dependencies": {"a": "1.0.0"}}, "package-lock.json": lock(**packages)},
                        MISMATCH_GAP)
        self.incomplete({"package.json": {**manifest, "overrides": {"b": "npm:d@1.0.0"}},
                         "package-lock.json": lock(**packages)}, MISMATCH_GAP)
        self.clean({"package.json": {"dependencies": {"b": "1.0.0"}, "overrides": {"b": "npm:c@1.0.0"}},
                    "package-lock.json": lock(**{"": {"dependencies": {"b": "1.0.0"}},
                                                 "node_modules/b": packages["node_modules/b"]})})
        self.found({"package.json": {**manifest, "overrides": {"b": "npm:web-lib@1.0.0"}},
                    "package-lock.json": lock(**{**packages, "node_modules/b": npm_entry("web-lib", "1.0.0",
                                                                                          name="web-lib")})}, KNOWN)

    # 9. legacy peer dependencies ---------------------------------------------

    def test_legacy_peer_dependencies(self):
        files = {"package.json": {"dependencies": {"a": "1.0.0"}},
                 "package-lock.json": lock(**{"": {}, "node_modules/a": npm_entry(
                     "a", "1.0.0", peerDependencies={"b": "^1.0.0"})})}
        self.incomplete(files, MISMATCH_GAP)
        self.clean({**files, ".npmrc": "legacy-peer-deps=true\n"})
        self.clean({**files, ".npmrc": "legacy-peer-deps\n"})
        self.incomplete({**files, ".npmrc": "legacy-peer-deps=false\n"}, MISMATCH_GAP)
        self.incomplete({**files, "other/.npmrc": "legacy-peer-deps=true\n"}, MISMATCH_GAP)
        root = {"package.json": {"peerDependencies": {"web-lib": "1.0.0"}}, "package-lock.json": npm_lock(),
                ".npmrc": "legacy-peer-deps=true\n"}
        self.found(root, KNOWN)
        self.incomplete({"package.json": {"dependencies": {"b": "1.0.0"}, "peerDependencies": {"b": "1.0.0"}},
                         "package-lock.json": npm_lock(), ".npmrc": "legacy-peer-deps=true\n"}, MISMATCH_GAP)

    # 10. several versions of one package -------------------------------------

    def test_multiple_declared_versions(self):
        manifest = '[package]\nname = "app"\n[dependencies]\nfoo = "1"\nfoo2 = {package = "foo", version = "2"}\n'
        both = ('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["foo 1.0.0", "foo 2.0.0"]\n'
                + cargo_lock("foo", "1.0.0") + cargo_lock("foo", "2.0.0"))
        self.clean({"Cargo.toml": manifest, "Cargo.lock": both})
        self.incomplete({"Cargo.toml": manifest.replace('"2"', '"3"'), "Cargo.lock": both}, MISMATCH_GAP)
        self.incomplete({"Cargo.toml": manifest.replace('foo2 = {package = "foo", version = "2"}\n', ""),
                         "Cargo.lock": both}, MISMATCH_GAP)
        poetry = ('[tool.poetry]\nname = "app"\n[tool.poetry.dependencies]\nsafe-lib = [\n'
                  '  {version = "^1.0", python = "<3.10"},\n  {version = "^2.0", python = ">=3.10"},\n]\n')
        two = poetry_lock(**{"safe-lib": "2.0"}).replace("[metadata]", '[[package]]\nname = "safe-lib"\n'
                                                                      'version = "1.8"\n[metadata]')
        self.clean({"pyproject.toml": poetry, "poetry.lock": two})
        three = two.replace("[metadata]", '[[package]]\nname = "safe-lib"\nversion = "3.0"\n[metadata]')
        self.incomplete({"pyproject.toml": poetry, "poetry.lock": three}, MISMATCH_GAP,
                        {"vulnerabilities.potential_exposure"})
        rust = manifest.replace("foo", "rust-lib")
        self.found({"Cargo.toml": rust, "Cargo.lock": both.replace("foo", "rust-lib")}, KNOWN)

    # 11. Poetry constraints --------------------------------------------------

    def test_space_separated_poetry_constraints(self):
        def allows(text, version):
            return any(iv.contains(version_key("pep440", version))
                       for iv in parse_constraint("PyPI", text, "poetry").intervals)
        for text in (">=1.0 <2.0", ">= 1.0 < 2.0", ">=1.0, <2.0", ">=1.0  <2.0,"):
            self.assertTrue(allows(text, "1.5"), text)
            self.assertFalse(allows(text, "2.0"), text)
        self.assertTrue(allows(">=1.0 <2.0 || >=3.0 <4.0", "3.5"))
        self.assertFalse(allows(">=1.0 <2.0 || >=3.0 <4.0", "2.5"))
        self.assertIsNone(parse_constraint("PyPI", ">=1.0 <x", "poetry"))
        self.clean({"pyproject.toml": '[tool.poetry.dependencies]\nplain-lib = ">=1.0 <2.0"\n'})
        self.clean({"pyproject.toml": '[tool.poetry.dependencies]\nsafe-lib = ">=1.0 <2.0"\n',
                    "poetry.lock": poetry_lock(**{"safe-lib": "1.5"})})

    # 12. constraints.txt -----------------------------------------------------

    def test_constraints_txt(self):
        self.clean({"requirements.txt": "-c constraints.txt\nsafe-lib==2.0.0\n", "constraints.txt": "safe-lib<3\n"})
        self.clean({"app/requirements.txt": "-c ../constraints.txt\n", "constraints.txt": "safe-lib<3\n"})
        self.found({"requirements.txt": "-r constraints.txt\n", "constraints.txt": "evil==1.0\n"}, MALWARE)
        self.incomplete({"requirements.txt": "-c constraints.txt\n",
                         "constraints.txt": "--index-url https://evil.example/simple\n"}, SOURCE_GAP)
        self.incomplete({"constraints.txt": "safe-lib<3\n"}, DECLARATION_GAP)

    # 13. crates.io protocol --------------------------------------------------

    def test_crates_io_protocol(self):
        for protocol in ("sparse", "git"):
            self.clean({**SAFE, ".cargo/config.toml": f'[registries.crates-io]\nprotocol = "{protocol}"\n'})
        self.clean({**SAFE, ".cargo/config.toml": '[registries.crates-io]\nmin-publish-age = "7 days"\n'})
        self.clean({"Cargo.lock": cargo_lock("rust-lib", "1.5.0").replace(
            CRATES, 'source = "sparse+https://index.crates.io/"\n')})
        for body in ('[registries.crates-io]\nprotocol = "other"\n',
                     '[registries.crates-io]\nindex = "https://evil.example"\n',
                     '[registries.other]\nprotocol = "sparse"\n'):
            self.incomplete({**SAFE, ".cargo/config.toml": body}, SOURCE_GAP)

    # Shared coverage ---------------------------------------------------------

    def test_valid_projects_complete(self):
        self.clean({"package.json": {"name": "app", "dependencies": {"a": "^1.0.0"},
                                     "overrides": {"b": "2.0.0", "unused": "1.0.0", "a": {"b": "$b"},
                                                   "c": "$a"}, "devDependencies": {"b": "2.0.0"}},
                    "package-lock.json": npm_lock(a="1.2.0", b="2.0.0", c="1.2.0"),
                    ".npmrc": "save-exact=true\n"})
        self.clean({"requirements.txt": "-c constraints.txt\n-r deps/base.txt\n",
                    "constraints.txt": "safe-lib>=1\n", "deps/base.txt": "safe-lib==2.0.0 --hash=sha256:abc\n",
                    "pip.conf": "[global]\nindex-url = https://pypi.org/simple\n"})

    def test_both_inspections_share_coverage(self):
        cases = [
            {"requirements.txt": "-c limits.txt\n", "limits.txt": "-r more.txt\n", "more.txt": "evil==1.0\n"},
            {"requirements.txt": "-r evil.txt --trusted-host x\n", "evil.txt": "evil==1.0\n"},
            {"package-lock.json": lock(**{"node_modules/a": {
                "version": "1.0.0", "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}})},
            {"package.json": {"overrides": {"web-lib@1.0.0": {"b": "1.0.0"}, "@s/*": "1.0.0"}}},
            {"pnpm-workspace.yaml": "overrides:\n  web-lib: 1.0.0\nregistry: https://evil.example/\n"},
        ]
        for files in cases:
            seen = {}

            def spy(label, real=vulnerabilities.collect_dependencies):
                def wrapper(ctx, result):
                    deps, found = real(ctx, result)
                    seen[label] = (deps, [(g.file, g.reason) for g in result.gaps])
                    return deps, found
                return wrapper
            with mock.patch.object(vulnerabilities, "collect_dependencies", spy("v")), \
                    mock.patch.object(malware, "collect_dependencies", spy("m")):
                report = self.run_files(files)
            self.assertEqual(seen["v"], seen["m"], files)
            self.assertTrue(seen["v"][0], files)
            self.assertTrue(rules(report), files)
            if seen["v"][1]:
                self.assertEqual(report.outcome, Outcome.INCOMPLETE, files)
                self.assertEqual({g.category for g in report.gaps}, {Category.VULNERABILITIES, Category.MALWARE})

    def test_coverage_gaps_prevent_a_clean_result(self):
        for files in ({"requirements.txt": r"--only-binary :all:\' --extra-index-url https://evil.example/s \'" + "\n"},
                      {"package.json": {"overrides": {"@scope/*": "1.0.0"}}},
                      {"pip.conf": "[global]\n  timeout = 1\n  index-url = https://evil.example/s\n"},
                      {".yarnrc": '"@foo:registry" "https://evil.example"\n'},
                      {".yarnrc.yml": 'npmScopes: {foo: {npmRegistryServer: "https://evil.example"}}\n'},
                      {"uv.toml": 'torch-backend = "auto"\n'},
                      {"pyproject.toml": '[tool.pdm.resolution.overrides]\nx = "https://evil.example/x.whl"\n'},
                      {".cargo/config.toml": 'include = ["mirror.toml"]\n',
                       ".cargo/mirror.toml": '[source.crates-io]\nreplace-with = "m"\n'},
                      {"pnpm-workspace.yaml": "registry: https://evil.example/\n"},
                      {"bunfig.toml": '[install]\nregistry = "https://evil.example/"\n'},
                      {"requirements.txt": "-r safe.txt --trusted-host x\n", "safe.txt": "safe-lib==2.0.0\n"}):
            report = self.run_files(files)
            self.assertEqual(report.outcome, Outcome.INCOMPLETE, files)
            self.assertEqual({g.category for g in report.gaps}, {Category.VULNERABILITIES, Category.MALWARE}, files)

    # pnpm overrides.rules wrapper --------------------------------------------

    def pnpm_forms(self, table):
        """The same pnpm overrides table in each place it can be declared."""
        yield {"package.json": {"pnpm": {"overrides": table}}}
        yield {"pnpm-workspace.yaml": json.dumps({"overrides": table})}
        yield {"pnpm-workspace.yaml": json.dumps({"packageConfigs": {"one": {"overrides": table}}})}
        yield {"pnpm-workspace.yaml": json.dumps({"packageConfigs": [{"match": ["one"], "overrides": table}]})}

    def test_valid_pnpm_override_rules(self):
        for wrapper in ({"unused": "warn"}, {"unused": "ignore"}, {}):
            for files in self.pnpm_forms({**wrapper, "rules": {"web-lib": "1.0.0"}}):
                self.found(files, KNOWN)
            for files in self.pnpm_forms({**wrapper, "rules": {"plain-lib": "1.0.0"}}):
                self.clean(files)
        for files in self.pnpm_forms({"rules": {}}):
            self.clean(files)

    def test_invalid_pnpm_override_rules_wrapper(self):
        for wrapper, setting in (({"unused": "never"}, "overrides.unused"), ({"unused": "true"}, "overrides.unused"),
                                 ({"unused": None}, "overrides.unused"), ({"unused": ["warn"]}, "overrides.unused"),
                                 ({"extra": "1.0.0"}, "overrides.extra"),
                                 ({"unused": "ignore", "extra": {"a": "1.0.0"}}, "overrides.extra")):
            for rules_, finding in (({"web-lib": "1.0.0"}, KNOWN), ({"evil": "1.0.0"}, MALWARE),
                                    ({"a>b": "npm:evil@1.0.0"}, MALWARE)):
                for files in self.pnpm_forms({**wrapper, "rules": rules_}):
                    report = self.incomplete(files, DECLARATION_GAP, {finding})
                    self.assertTrue(any(setting in g.reason for g in report.gaps), (files, report.gaps))

    def test_malformed_pnpm_override_rules(self):
        for value in (["web-lib"], None):
            for files in self.pnpm_forms({"unused": "warn", "rules": value}):
                self.incomplete(files, DECLARATION_GAP)
            for files in self.pnpm_forms({"rules": value, "evil": "1.0.0"}):
                self.incomplete(files, DECLARATION_GAP, {MALWARE})
        for table in (["web-lib"], "web-lib"):
            for files in self.pnpm_forms(table):
                self.incomplete(files, DECLARATION_GAP)
        self.incomplete({"package.json": {"pnpm": {"overrides": {"rules": 1}}}}, DECLARATION_GAP)
