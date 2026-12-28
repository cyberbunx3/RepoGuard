from helpers import FIXTURES, FolderCase, inspect_folder, rules
from repoguard.engine.code.config import YamlUnsupported, read_yaml
from repoguard.engine.model import Certainty, Outcome


class CodeTests(FolderCase):
    def test_clean_project_has_no_findings(self):
        report = inspect_folder(FIXTURES / "clean")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES)

    def test_suspicious_patterns_are_indicators(self):
        report = inspect_folder(FIXTURES / "code")
        expected = {"code.dynamic_execution", "code.shell_command", "code.remote_code_execution_chain",
                    "code.raw_ip_connection", "code.elevated_privileges", "code.install_script",
                    "code.broad_permissions", "code.risky_workflow", "code.custom_model_code"}
        self.assertEqual(expected - rules(report), set())
        self.assertTrue(all(f.certainty == Certainty.POTENTIAL for f in report.findings))
        self.assertEqual(report.gaps, [])
        shell_lines = {f.line for f in report.findings if f.file == "install.sh"}
        self.assertEqual(shell_lines, {3})

    def test_aliased_imports(self):
        self.write("a.py", "from pickle import loads as l\nimport os as o\nl(b'')\no.system('id')\n")
        self.assertTrue({"code.unsafe_deserialization", "code.shell_command"} <= rules(self.scan()))

    def test_unparseable_and_unsupported_code(self):
        self.write("broken.py", "def (:\n")
        self.write("main.go", "package main\n")
        report = self.scan()
        self.assertEqual({g.file for g in report.gaps}, {"broken.py", "main.go"})
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)

    def test_yaml_reader_rejects_anchors(self):
        self.assertEqual(read_yaml("a:\n- x\n- y: 1\n  z: 2\n"), {"a": ["x", {"y": "1", "z": "2"}]})
        with self.assertRaises(YamlUnsupported):
            read_yaml("a: &x 1\nb: *x\n")
