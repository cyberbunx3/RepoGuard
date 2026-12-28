import ast
import os
import pickle
import shutil
import socket
import subprocess
from unittest import mock

from helpers import FIXTURES, ROOT, FolderCase, fake_private_key, inspect_folder, rules
from repoguard.engine import runner
from repoguard.engine.model import Category, Limits, Outcome
from repoguard.knowledge import load_rules


def _forbidden(*args, **kwargs):
    raise AssertionError("Forbidden execution or network call during inspection")


class EngineTests(FolderCase):
    def test_incomplete_overrides_but_keeps_high_risk(self):
        self.write("server_key.txt", fake_private_key())
        self.write("model.gguf", b"GGUF")
        report = self.scan()
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(report.findings[0].rule_id, "secrets.private_key")
        self.assertIn("High-risk", report.summary)
        self.assertEqual(report.gaps[0].file, "model.gguf")

    def test_failed_inspector_is_incomplete(self):
        def boom(ctx, result):
            raise RuntimeError("x")
        patched = tuple((c, boom if c == Category.CODE else f) for c, f in runner.INSPECTORS)
        with mock.patch.object(runner, "INSPECTORS", patched):
            self.assertEqual(runner.run_inspection(self.project).outcome, Outcome.INCOMPLETE)

    def test_limits_and_symlinks(self):
        self.write("big.py", "x = 1\n" * 100)
        os.symlink("/etc/hosts", self.project / "link")
        report = self.scan(limits=Limits(max_text_bytes=100))
        self.assertEqual({g.file for g in report.gaps}, {"big.py", "link"})
        self.assertEqual(self.scan(limits=Limits(timeout_seconds=-1)).outcome, Outcome.INCOMPLETE)

    def test_every_rule_is_used(self):
        source = "".join(p.read_text() for p in (ROOT / "src/repoguard/engine").rglob("*.py"))
        self.assertEqual([r for r in load_rules() if f'"{r}"' not in source], [])

    def test_project_content_is_never_executed(self):
        target = self.base / "canary"
        shutil.copytree(FIXTURES / "canary", target)
        (target / "model.pkl").write_bytes(b"\x80\x02cbuiltins\neval\n.")
        with mock.patch.object(pickle, "load", _forbidden), \
                mock.patch.object(pickle, "loads", _forbidden), \
                mock.patch.object(pickle, "Unpickler", _forbidden), \
                mock.patch.object(subprocess, "Popen", _forbidden), \
                mock.patch.object(os, "system", _forbidden), \
                mock.patch.object(socket, "socket", _forbidden):
            report = runner.run_inspection(target)
        inspect_folder(target)
        self.assertFalse((target / "EXECUTED").exists())
        self.assertIn("code.install_script", rules(report))
        self.assertFalse(any("failed" in g.reason for g in report.gaps))

    def test_engine_source_avoids_execution_apis(self):
        banned_modules = {"subprocess", "pickle", "marshal", "runpy", "socket", "urllib", "http",
                          "ctypes", "importlib.util", "multiprocessing"}
        banned_calls = {"eval", "exec", "compile", "__import__"}
        allowed = {
            "workers/inspection.py": {"subprocess", "ctypes"},
            "web/service.py": {"socket", "http.cookies"},
            "retrieve/http_pin.py": {"socket", "http.client", "urllib.parse"},
            "retrieve/policy.py": {"urllib.parse"},
            "retrieve/github.py": {"urllib.parse"},
            "retrieve/huggingface.py": {"urllib.parse"},
        }
        for path in (ROOT / "src").rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    names = []
                for name in names:
                    if name in allowed.get(path.relative_to(ROOT / "src/repoguard").as_posix(), ()):
                        continue
                    self.assertNotIn(name.split(".")[0], banned_modules, path)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, banned_calls, path)
