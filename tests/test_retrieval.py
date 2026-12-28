import io
import json
import os
import struct
import subprocess
import sys
import tarfile
import threading
import time
from pathlib import Path
from unittest import mock

from helpers import FIXTURES, ROOT, FolderCase, rules
from repoguard.engine.model import Outcome
from repoguard.retrieve import workspace as ws
from repoguard.retrieve.archive import extract_tar_gz
from repoguard.retrieve.http_pin import HttpClient
from repoguard.retrieve.policy import Budget, Cancelled, RetrievalError, RetrievalLimits, ip_allowed, parse_target
from repoguard.session import inspect_url

SHA = "a" * 40
PUBLIC_IP = "140.82.112.3"


class FakeReply(io.BytesIO):
    def __init__(self, status, body, headers):
        super().__init__(body)
        self.status, self.headers = status, {"Content-Length": str(len(body)), **headers}

    def getheaders(self):
        return list(self.headers.items())


class FakeNet:
    """Serves canned responses and records every request."""

    def __init__(self, routes, addresses=(PUBLIC_IP,)):
        self.routes, self.addresses, self.requests, self.connected = routes, list(addresses), [], []

    def client(self, source, budget):
        return HttpClient(source, budget, resolve=lambda host: self.addresses, connect=self.connect)

    def connect(self, host, ip, timeout):
        net = self
        net.connected.append(ip)

        class Conn:
            def request(self, method, path, headers):
                self.url, self.headers = f"https://{host}{path}", headers
                net.requests.append(self.url)

            def getresponse(self):
                route = net.routes.get(self.url, (404, b"", {}))
                if callable(route):
                    route = route(self.headers)
                return FakeReply(*route)

            def close(self):
                pass
        return Conn()


def ok(data):
    return 200, json.dumps(data).encode() if not isinstance(data, bytes) else data, {}


def tarball(files, extra=()):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        root = tarfile.TarInfo("repo-root")
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        for name, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(f"repo-root/{name}")
            info.size, info.mode = len(data), 0o755
            tar.addfile(info, io.BytesIO(data))
        for info in extra:
            tar.addfile(info)
    return buffer.getvalue()


TREE = f"https://api.github.com/repos/owner/repo/git/trees/{SHA}?recursive=1"


def tree(*paths, truncated=False):
    return ok({"sha": SHA, "truncated": truncated,
               "tree": [{"path": p, "type": "blob", "mode": "100644"} for p in paths]})


def github_routes(archive):
    paths = []
    if archive:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            paths = [m.name.split("/", 1)[1] for m in tar if not m.isdir()]
    return {
        "https://api.github.com/repos/owner/repo": ok({"private": False, "default_branch": "main"}),
        "https://api.github.com/repos/owner/repo/commits/main": ok(SHA.encode()),
        f"https://codeload.github.com/owner/repo/tar.gz/{SHA}": ok(archive),
        TREE: tree(*paths),
    }


def ranged(data):
    def handler(headers):
        start, end = map(int, headers["Range"].removeprefix("bytes=").split("-"))
        return 206, data[start:end + 1], {"Content-Range": f"bytes {start}-{end}/{len(data)}"}
    return handler


class RetrievalCase(FolderCase):
    def setUp(self):
        super().setUp()
        self.work = self.base / "work"
        self.work.mkdir()

    def run_url(self, url, net, **kwargs):
        try:
            return inspect_url(url, client_factory=net.client, workspace_base=self.work, **kwargs)
        finally:
            self.assertEqual(list(self.work.iterdir()), [])


class PolicyTests(RetrievalCase):
    def test_supported_and_rejected_links(self):
        self.assertEqual(parse_target("https://github.com/owner/repo.git").repo, "owner/repo")
        self.assertEqual(parse_target("https://huggingface.co/datasets/o/d").kind, "dataset")
        self.assertEqual(parse_target("https://huggingface.co/spaces/o/s").kind, "space")
        for bad in ("http://github.com/o/r", "https://github.com.evil.test/o/r", "https://user@github.com/o/r",
                    "https://github.com:8443/o/r", "https://127.0.0.1/o/r", "file:///etc/passwd",
                    "https://github.com/o", "https://huggingface.co/docs/x", "https://github.com/o/r/blob/main/x"):
            with self.assertRaises(RetrievalError, msg=bad):
                parse_target(bad)

    def test_private_addresses_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
                   "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "224.0.0.1"):
            self.assertFalse(ip_allowed(ip), ip)
        self.assertTrue(ip_allowed(PUBLIC_IP))

    def test_dns_answer_with_private_address_is_refused(self):
        net = FakeNet({}, addresses=(PUBLIC_IP, "127.0.0.1"))
        report = self.run_url("https://github.com/owner/repo", net)
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual(net.connected, [])

    def test_redirects_are_revalidated(self):
        start = "https://api.github.com/repos/owner/repo"
        for location in ("https://evil.test/x", "http://api.github.com/x", "https://169.254.169.254/",
                         "https://huggingface.co/x"):
            net = FakeNet({start: (302, b"", {"Location": location})})
            report = self.run_url("https://github.com/owner/repo", net)
            self.assertIn("does not trust", report.gaps[0].reason)
            self.assertEqual(net.requests, [start])
        loop = FakeNet({start: (302, b"", {"Location": start})})
        self.assertIn("too many", self.run_url("https://github.com/owner/repo", loop).gaps[0].reason)

    def test_dns_rebinding_on_redirect(self):
        start = "https://api.github.com/repos/owner/repo"
        net = FakeNet({start: (302, b"", {"Location": "https://codeload.github.com/x"})})
        answers = iter([[PUBLIC_IP], ["10.0.0.5"]])
        client = HttpClient("github", Budget(), resolve=lambda h: next(answers), connect=net.connect)
        with self.assertRaises(RetrievalError):
            client.get_bytes(start, 100)
        self.assertEqual(net.connected, [PUBLIC_IP])


class ArchiveTests(RetrievalCase):
    def extract(self, data, **limits):
        path = self.base / "a.tar.gz"
        path.write_bytes(data)
        return extract_tar_gz(path, self.project, Budget(RetrievalLimits(**limits)))

    def test_files_are_not_executable_and_links_skipped(self):
        link = tarfile.TarInfo("repo-root/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        gaps = self.extract(tarball({"run.sh": "echo hi"}, [link]))
        self.assertEqual([g.file for g in gaps], ["link"])
        self.assertFalse((self.project / "link").exists())
        self.assertEqual((self.project / "run.sh").stat().st_mode & 0o111, 0)

    def test_traversal_and_malformed_archives(self):
        for data in (tarball({"../../escape": "x"}), b"not a gzip", tarball({"a": "b"})[:-20]):
            with self.assertRaises(RetrievalError):
                self.extract(data)
        self.assertFalse((self.base / "escape").exists())

    def test_archive_limits(self):
        with self.assertRaises(RetrievalError):
            self.extract(tarball({"a": "1", "b": "2"}), max_files=1)
        with self.assertRaises(RetrievalError):
            self.extract(tarball({"bomb": b"\0" * (12 * 1024 * 1024)}), max_expansion_ratio=2)
        gaps = self.extract(tarball({"big": "x" * 100}), max_file_bytes=10)
        self.assertEqual(gaps[0].file, "big")


class SessionTests(RetrievalCase):
    def test_github_inspection_never_follows_or_runs_content(self):
        files = {p.name: p.read_bytes() for p in (FIXTURES / "canary").iterdir() if p.name != "setup.py"}
        files["README.md"] = "See https://evil.test/payload and https://api.github.com/repos/x/y"
        net = FakeNet(github_routes(tarball(files)))
        report = self.run_url("https://github.com/owner/repo", net)
        self.assertIn("code.install_script", rules(report))
        self.assertEqual(len(net.requests), 4)
        self.assertFalse(os.path.exists("EXECUTED"))

    def test_archive_matching_git_tree_is_complete(self):
        routes = github_routes(tarball({"src/a.txt": "hello"}))
        routes[TREE] = ok({"truncated": False, "tree": [
            {"path": "src", "type": "tree", "mode": "040000"},
            {"path": "src/a.txt", "type": "blob", "mode": "100644"}]})
        report = self.run_url("https://github.com/owner/repo", FakeNet(routes))
        self.assertEqual(report.gaps, [])
        self.assertEqual(report.outcome, Outcome.NO_KNOWN_ISSUES)

    def test_files_left_out_of_archive_are_incomplete(self):
        routes = github_routes(tarball({"a.txt": "hello"}))
        routes[TREE] = tree("a.txt", ".gitattributes", "hidden.py")
        report = self.run_url("https://github.com/owner/repo", FakeNet(routes))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertEqual([g.file for g in report.gaps], [".gitattributes", "hidden.py"])
        self.assertIn("left out", report.gaps[0].reason)
        routes[TREE] = tree("a.txt", *(f"f{i}.txt" for i in range(30)))
        report = self.run_url("https://github.com/owner/repo", FakeNet(routes))
        self.assertEqual(len(report.gaps), 21)
        self.assertIn("10 more files", report.gaps[-1].reason)

    def test_skipped_archive_members_are_not_reported_missing(self):
        link = tarfile.TarInfo("repo-root/link")
        link.type, link.linkname = tarfile.SYMTYPE, "a.txt"
        report = self.run_url("https://github.com/owner/repo",
                              FakeNet(github_routes(tarball({"a.txt": "hello"}, [link]))))
        self.assertEqual([g.reason for g in report.gaps], ["Links inside the project are not followed."])

    def test_unverified_git_tree_is_incomplete(self):
        bad = [
            (404, b"", {}), (500, b"", {}), (403, b"", {"x-ratelimit-remaining": "0"}),
            ok(b"not json"), ok([]), ok({}), tree("a.txt", truncated=True),
            ok({"tree": [{"path": "a.txt", "type": "blob"}]}),
            ok({"truncated": False, "tree": {}}),
            ok({"truncated": False, "tree": ["a.txt"]}),
            ok({"truncated": False, "tree": [{"path": "a.txt", "type": "other"}]}),
            tree("a.txt", "a.txt"), tree("../a.txt"), tree(),
        ]
        for reply in bad:
            routes = github_routes(tarball({"a.txt": "hello"}))
            routes[TREE] = reply
            report = self.run_url("https://github.com/owner/repo", FakeNet(routes))
            self.assertEqual(report.outcome, Outcome.INCOMPLETE, reply)
            self.assertIn("could not verify", report.gaps[0].reason)
            self.assertEqual(report.files_seen, 1)
        routes = github_routes(tarball({"a.txt": "hello"}))
        routes[TREE] = tree("a.txt", "x" * 200)
        report = self.run_url("https://github.com/owner/repo", FakeNet(routes),
                              retrieval_limits=RetrievalLimits(max_metadata_bytes=100))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        self.assertIn("could not verify", report.gaps[0].reason)

    def test_submodule_in_git_tree_is_incomplete(self):
        routes = github_routes(tarball({"a.txt": "hello"}))
        routes[TREE] = ok({"truncated": False, "tree": [
            {"path": "a.txt", "type": "blob"}, {"path": "vendor", "type": "commit"}]})
        report = self.run_url("https://github.com/owner/repo", FakeNet(routes))
        self.assertEqual([g.file for g in report.gaps], ["vendor"])

    def test_cancellation_during_git_tree_request(self):
        cancel = threading.Event()
        routes = github_routes(tarball({"a.txt": "hello"}))

        def stop(headers):
            cancel.set()
            return tree("a.txt")

        routes[TREE] = stop
        with self.assertRaises(Cancelled):
            self.run_url("https://github.com/owner/repo", FakeNet(routes), cancel=cancel)

    def test_huggingface_model(self):
        header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
        model = struct.pack("<Q", len(header)) + header + b"\0" * 4
        config = b'{"auto_map": {"AutoModel": "m.M"}}'
        base = f"https://huggingface.co/o/m/resolve/{SHA}/"
        net = FakeNet({
            "https://huggingface.co/api/models/o/m?blobs=true": ok({"sha": SHA, "private": False, "gated": False,
                "siblings": [{"rfilename": "config.json", "size": len(config)},
                             {"rfilename": "model.safetensors", "size": len(model)},
                             {"rfilename": "model.gguf", "size": 10}]}),
            base + "config.json": (307, b"", {"Location": "/api/resolve-cache/config.json"}),
            "https://huggingface.co/api/resolve-cache/config.json": ok(config),
            base + "model.safetensors": (302, b"", {"Location": "https://us.aws.cdn.hf.co/blob"}),
            "https://us.aws.cdn.hf.co/blob": ranged(model),
        })
        report = self.run_url("https://huggingface.co/o/m", net)
        self.assertEqual(rules(report), {"code.custom_model_code"})
        self.assertEqual([g.file for g in report.gaps], ["model.gguf"])
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)

    def test_huggingface_rejects_gated_and_unsafe_paths(self):
        api = "https://huggingface.co/api/datasets/o/d?blobs=true"
        for meta in ({"sha": SHA, "private": False, "gated": "auto", "siblings": []},
                     {"sha": SHA, "private": False, "siblings": [{"rfilename": "../x", "size": 1}]}):
            report = self.run_url("https://huggingface.co/datasets/o/d", FakeNet({api: ok(meta)}))
            self.assertEqual(report.outcome, Outcome.INCOMPLETE)

    def test_failures_timeouts_and_cancellation_clean_up(self):
        url = "https://github.com/owner/repo"
        self.assertIn("not found", self.run_url(url, FakeNet({})).gaps[0].reason)
        net = FakeNet(github_routes(tarball({"a.txt": "x" * 1000})))
        report = self.run_url(url, net, retrieval_limits=RetrievalLimits(max_download_bytes=100))
        self.assertEqual(report.outcome, Outcome.INCOMPLETE)
        report = self.run_url(url, net, retrieval_limits=RetrievalLimits(total_timeout=-1))
        self.assertIn("too long", report.gaps[0].reason)

        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(Cancelled):
            self.run_url(url, net, cancel=cancel)
        with mock.patch("repoguard.session.inspect_folder", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_url(url, net)

    def test_stalled_dns_lookup_times_out(self):
        release = threading.Event()
        self.addCleanup(release.set)

        def factory(source, budget):
            return HttpClient(source, budget, resolve=lambda host: release.wait(30) and [PUBLIC_IP],
                              connect=lambda *a: self.fail("connected after stalled lookup"))

        for limits, reason in ((RetrievalLimits(request_timeout=0.2), "Looking up"),
                               (RetrievalLimits(request_timeout=30, total_timeout=0.2), "too long")):
            start = time.monotonic()
            report = inspect_url("https://github.com/owner/repo", retrieval_limits=limits,
                                 client_factory=factory, workspace_base=self.work)
            self.assertLess(time.monotonic() - start, 5)
            self.assertEqual(report.outcome, Outcome.INCOMPLETE)
            self.assertIn(reason, report.gaps[0].reason)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_cleanup_after_forced_termination(self):
        code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from pathlib import Path; "
                "from repoguard.retrieve.workspace import workspace\n"
                "with workspace(Path(sys.argv[2])) as (root, project):\n"
                "    print(root, flush=True); time.sleep(60)")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", code, str(ROOT / "src"), str(self.work)],
                                 stdout=subprocess.PIPE, text=True)
        try:
            orphan = Path(child.stdout.readline().strip())
            ws.sweep_stale(self.work)
            self.assertTrue(orphan.exists())  # still owned by a running process
        finally:
            child.kill()
            child.wait()
            child.stdout.close()
        with ws.workspace(self.work):
            self.assertFalse(orphan.exists())
        self.assertEqual(list(self.work.iterdir()), [])

    def test_cleanup_spares_active_and_unrelated_files(self):
        unrelated = [self.work / "notes.txt", self.work / f"{ws.PREFIX}old", self.work / f"{ws.PREFIX}{'0' * 16}"]
        unrelated[0].write_text("keep")
        unrelated[1].mkdir()
        unrelated[2].mkdir()
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "keep.txt").write_text("keep")
        link = self.work / f"{ws.PREFIX}{'1' * 16}.lock"
        os.symlink(outside / "keep.txt", link)
        with ws.workspace(self.work) as (active, _):
            ws.sweep_stale(self.work)
            self.assertTrue(active.exists())
        for path in (*unrelated, link, outside / "keep.txt"):
            self.assertTrue(os.path.lexists(path), path)
