import contextlib
import io
from unittest import mock

from helpers import FIXTURES, FolderCase, fake_private_key, inspect_folder
from repoguard import cli
from repoguard.engine.model import CATEGORY_NAMES
from repoguard.report.text import clean, render
from repoguard.session import inspect_url
from test_retrieval import FakeNet, github_routes, tarball


class CliTests(FolderCase):
    def run_cli(self, argv, result=None, answer=None):
        out, err = io.StringIO(), io.StringIO()
        kwargs = {"side_effect": result} if isinstance(result, BaseException) or callable(result) \
            else {"return_value": result}
        with mock.patch.object(cli, "inspect_url", **kwargs) as fake, \
                mock.patch("builtins.input", return_value=answer), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue(), fake

    def test_prompt_and_inspect_command(self):
        report = inspect_folder(FIXTURES / "clean")
        url = "https://github.com/owner/repo"
        for argv, answer in (([], url), (["inspect", url], None)):
            code, out, err, fake = self.run_cli(argv, report, answer)
            self.assertEqual(code, 0)
            self.assertEqual(fake.call_args.args[0], url)
            self.assertIn("NO KNOWN ISSUES DETECTED", out)
            self.assertIn("Ctrl-C", err)
            for name in CATEGORY_NAMES.values():
                self.assertIn(name, out)

    def test_incomplete_report(self):
        self.write("key.txt", fake_private_key())
        self.write("model.gguf", b"GGUF")
        code, out, _, _ = self.run_cli(["inspect", "x"], self.scan())
        self.assertEqual(code, 1)
        for text in ("SCAN INCOMPLETE", "Why it is incomplete: 1 not supported", "High-risk findings: 1",
                     "What was not inspected", "model.gguf", "Incomplete"):
            self.assertIn(text, out)

    def test_errors_and_cancellation(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(["inspect", "http://example.test"]), 1)
        self.assertIn("https://", err.getvalue())
        self.assertEqual(self.run_cli(["inspect", "x"], KeyboardInterrupt())[0], 130)
        self.assertEqual(self.run_cli(["inspect", "x"], RuntimeError("secret"))[0], 1)
        self.assertEqual(self.run_cli(["bogus"])[0], 1)

    def test_cancellation_cleans_workspace(self):
        work = self.base / "work"
        work.mkdir()
        net = FakeNet(github_routes(tarball({"a.py": "x = 1\n"})))

        def real(url, cancel):
            return inspect_url(url, cancel=cancel, client_factory=net.client, workspace_base=work)

        with mock.patch("repoguard.session.inspect_folder", side_effect=KeyboardInterrupt):
            code = self.run_cli(["inspect", "https://github.com/owner/repo"], real)[0]
        self.assertEqual(code, 130)
        self.assertEqual(list(work.iterdir()), [])

    def test_update_reference_command(self):
        from repoguard.reference import update
        from repoguard.reference.sources import ReferenceDataError
        good, bad = update.UpdateResult("npm", True, "ok"), update.UpdateResult("PyPI", False, "no")
        with mock.patch.object(update, "update_reference", return_value=[good]) as fake:
            self.assertEqual(self.run_cli(["update-reference", "--ecosystem", "npm"])[0], 0)
            self.assertEqual(fake.call_args.args[0], ["npm"])
            fake.return_value = [good, bad]
            self.assertEqual(self.run_cli(["update-reference"])[0], 1)
            self.assertIsNone(fake.call_args.args[0])
            fake.side_effect = ReferenceDataError("registry failed")
            code, _, err, _ = self.run_cli(["update-reference"])
            self.assertEqual(code, 1)
            self.assertIn("registry failed", err)
        self.assertEqual(self.run_cli(["update-reference", "--ecosystem", "Go"])[0], 1)

    def test_inspection_uses_installed_reference_data(self):
        work = self.base / "work"
        work.mkdir()
        net = FakeNet(github_routes(tarball({"requirements.txt": "fixture-lib==1.2.0\n"})))

        def real(url, cancel):
            return inspect_url(url, cancel=cancel, client_factory=net.client, workspace_base=work)

        with mock.patch.dict("os.environ", {"REPOGUARD_REFERENCE_DIR": str(self.reference())}):
            code, out, _, _ = self.run_cli(["inspect", "https://github.com/owner/repo"], real)
        self.assertEqual(code, 0, out)
        self.assertIn("GHSA-test-0001", out)

    def test_terminal_output_is_sanitized(self):
        self.assertEqual(clean("a\x1b[2Jb\u202ec\nd"), "a?[2Jb?c d")
        self.write("evil\x1b]0;x\x07.py", "eval(x)  # \x1b[31m\n")
        text = render(self.scan())
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
