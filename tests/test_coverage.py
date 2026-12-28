import json
import os
from unittest import mock

from helpers import FIXTURES, FolderCase, rules
from repoguard.engine import runner
from repoguard.engine.model import Category, CoverageStatus, GapKind, InspectionTimeout, Outcome
from repoguard.report import make_finding
from test_retrieval import SHA, FakeNet, RetrievalCase, ok


def statuses(report):
    return {c.category: c.status for c in report.coverage}


class CoverageTests(FolderCase):
    def test_clean_report_has_complete_coverage(self):
        self.write("a.py", "x = 1\n")
        self.assertEqual(set(statuses(self.scan()).values()), {CoverageStatus.COMPLETE})

    def test_missing_malicious_package_list(self):
        data = json.loads((FIXTURES / "reference.json").read_text())
        del data["malicious_packages"]
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        self.write("model.pkl", b"\x80\x02cbuiltins\neval\n.")
        report = self.scan(reference_path=self.reference(data))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertIn("malware.dangerous_pickle", rules(report))
        self.assertEqual([(g.category, g.kind) for g in report.gaps], [(Category.MALWARE, GapKind.UNAVAILABLE)])
        self.assertEqual(statuses(report)[Category.VULNERABILITIES], CoverageStatus.COMPLETE)

    def test_missing_reference_marks_each_capability_unavailable(self):
        self.write("requirements.txt", "safe-lib==2.0.0\n")
        report = self.scan()
        self.assertEqual({(g.category, g.kind) for g in report.gaps},
                         {(Category.MALWARE, GapKind.UNAVAILABLE), (Category.VULNERABILITIES, GapKind.UNAVAILABLE)})

    def test_skipped_files_affect_relevant_categories(self):
        self.write("model.gguf", b"GGUF")
        self.write("report.docx", b"PK\x03\x04")
        self.write("sheet.xlsx", b"PK\x03\x04")
        report = self.scan()
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertTrue(all(g.kind == GapKind.UNSUPPORTED for g in report.gaps))
        self.assertEqual(statuses(report), {
            Category.MALWARE: CoverageStatus.INCOMPLETE, Category.SECRETS: CoverageStatus.INCOMPLETE,
            Category.CODE: CoverageStatus.COMPLETE, Category.VULNERABILITIES: CoverageStatus.COMPLETE})

    def test_unknown_skipped_file_is_uncertain(self):
        os.symlink("/etc/hosts", self.project / "link")
        report = self.scan()
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(set(statuses(report).values()), {CoverageStatus.UNCERTAIN})

    def test_media_is_informational(self):
        self.write("logo.png", b"\x89PNG\r\n\x1a\n" + b"\0" * 32)
        report = self.scan()
        self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES)
        self.assertTrue(any("not inspected" in n for c in report.checks for n in c.notes))

    def test_previously_ignored_dependency_formats(self):
        for name in ("app.csproj", "Package.swift", "mix.lock", "pubspec.yaml", "requirements-dev.in"):
            self.write(name, "x\n")
        report = self.scan(reference_path=self.reference())
        flagged = {g.file for g in report.gaps if g.category == Category.VULNERABILITIES}
        self.assertEqual(len(flagged), 5)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)

    def test_findings_survive_inspector_failure(self):
        self.write("a.py", "x = 1\n")
        for error in (RuntimeError, InspectionTimeout):
            def partial(ctx, result, error=error):
                result.findings.append(make_finding("code.dynamic_execution", ctx.files[0], 1))
                raise error
            patched = tuple((c, partial if c == Category.CODE else f) for c, f in runner.INSPECTORS)
            with mock.patch.object(runner, "INSPECTORS", patched):
                report = runner.run_inspection(self.project)
            self.assertEqual(report.outcome, Outcome.INCOMPLETE)
            self.assertIn("code.dynamic_execution", rules(report))
            self.assertEqual(report.gaps[0].kind, GapKind.FAILED)


class RetrievalCoverageTests(RetrievalCase):
    def test_huggingface_media_and_office_files(self):
        net = FakeNet({"https://huggingface.co/api/models/o/m?blobs=true": ok({
            "sha": SHA, "private": False, "gated": False,
            "siblings": [{"rfilename": "a.png", "size": 10}, {"rfilename": "b.docx", "size": 10}]})})
        report = self.run_url("https://huggingface.co/o/m", net)
        self.assertEqual(len(net.requests), 1)
        self.assertTrue(any("not downloaded or inspected" in n for n in report.notes))
        self.assertEqual([g.file for g in report.gaps], ["b.docx"])
        self.assertEqual(statuses(report)[Category.MALWARE], CoverageStatus.INCOMPLETE)
        self.assertEqual(statuses(report)[Category.CODE], CoverageStatus.COMPLETE)
