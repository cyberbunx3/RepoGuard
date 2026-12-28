import os
import sys
import time
from unittest import mock

from helpers import FolderCase
from repoguard.engine.model import Limits, Outcome
from repoguard.workers import inspection


def fake_worker(code):
    return mock.patch.object(inspection, "_worker_command", lambda: [sys.executable, "-I", "-B", "-c", code])


class WorkerTests(FolderCase):
    def test_stuck_worker_is_killed_and_incomplete(self):
        pid_file = self.base / "pid"
        code = (f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); "
                "time.sleep(60)")
        start = time.monotonic()
        with fake_worker(code):
            report = self.scan(limits=Limits(timeout_seconds=0.5, hard_timeout_grace=0.5))
        self.assertLess(time.monotonic() - start, 10)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertIn("too long", report.gaps[0].reason)
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pid_file.read_text()), 0)

    def test_crashed_or_invalid_worker_is_incomplete(self):
        for code in ("raise SystemExit(1)", "print('not json')",
                     "print('{\"outcome\": \"NO KNOWN ISSUES DETECTED\"}')"):
            with fake_worker(code):
                self.assertEqual(self.scan().outcome, Outcome.INCOMPLETE)

    def test_parent_stops_worker_over_memory_limit(self):
        self.assertGreater(inspection.process_memory(os.getpid()), 0)
        code = "import time; data = b'x' * (300 * 1024 * 1024); time.sleep(30)"
        with fake_worker(code):
            report = self.scan(limits=Limits(timeout_seconds=10, max_memory_bytes=150 * 1024 * 1024))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertIn("too much memory", report.gaps[0].reason)

    def test_worker_ignores_modules_in_project(self):
        self.write("json.py", "open('EXECUTED', 'w')\n")
        self.write("repoguard.py", "open('EXECUTED', 'w')\n")
        cwd = os.getcwd()
        os.chdir(self.project)
        try:
            report = self.scan()
        finally:
            os.chdir(cwd)
        self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES)
        self.assertFalse((self.project / "EXECUTED").exists())
        self.assertFalse((inspection.PACKAGE_ROOT / "EXECUTED").exists())

    def test_language_coverage_note(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(self.scan().notes, [])
        self.write("b.ts", "const x = 1;\n")
        self.write("c.sh", "echo hi\n")
        notes = self.scan().notes
        self.assertEqual(len(notes), 1)
        self.assertIn("JavaScript/TypeScript and shell script", notes[0])
        self.assertIn("less thorough than for Python", notes[0])

    def test_embedded_shell_coverage_note(self):
        self.write("package.json", '{"name": "x"}')
        self.write("Dockerfile", "FROM scratch\n")
        self.assertEqual(self.scan().notes, [])
        self.write("package.json", '{"scripts": {"build": "make"}}')
        self.write("Dockerfile", "FROM scratch\nRUN make\n")
        self.write(".github/workflows/ci.yml", "jobs:\n  a:\n    steps:\n      - run: make\n")
        notes = self.scan().notes
        self.assertEqual(len(notes), 1)
        self.assertIn("Dockerfiles, package.json, workflow files", notes[0])
        self.assertIn("only install-time scripts", notes[0])
