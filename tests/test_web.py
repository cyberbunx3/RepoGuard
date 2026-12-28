import http.client
import json
import re
import socket
import threading
import time
from pathlib import Path
from unittest import mock

import uvicorn

from helpers import FIXTURES, FolderCase, inspect_folder
from repoguard.report.text import render, view
from repoguard.session import inspect_url
from repoguard.web import service
from test_retrieval import FakeNet, github_routes, tarball

URL = "https://github.com/owner/repo"


class WebTests(FolderCase):
    def setUp(self):
        super().setUp()
        self.inspector = mock.Mock(return_value=inspect_folder(FIXTURES / "clean"))
        self.quit = threading.Event()
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        self.host = f"127.0.0.1:{self.port}"
        self.app, self.job = service.create_app(self.port, lambda *a, **k: self.inspector(*a, **k), self.quit.set)
        self.server = uvicorn.Server(uvicorn.Config(self.app, access_log=False, log_level="error", lifespan="off"))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [sock]}, daemon=True)
        self.thread.start()
        while not self.server.started:
            time.sleep(0.01)
        status, headers, body = self.request("GET", "/", auth=False)
        self.page = body.decode()
        self.secret = re.search(r'name="repoguard-session" content="([^"]+)"', self.page).group(1)
        self.set_cookie = headers["set-cookie"]
        self.cookie = self.set_cookie.split(";")[0]

    def tearDown(self):
        self.job.shutdown()
        self.server.should_exit = True
        self.thread.join(5)
        super().tearDown()

    def request(self, method, path, body=None, auth=True, **overrides):
        headers = {"Host": self.host}
        if auth:
            headers.update({"X-RepoGuard-Secret": self.secret, "Cookie": self.cookie,
                            "Origin": f"http://{self.host}", "Sec-Fetch-Site": "same-origin"})
        if body is not None:
            headers["Content-Type"] = "application/json"
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
        for key, value in overrides.items():
            key = key.replace("_", "-")
            if value is None:
                headers.pop(key, None)
            else:
                headers[key] = value
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for key, value in headers.items():
            conn.putheader(key, value)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        result = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        conn.close()
        return result

    def wait_done(self):
        for _ in range(200):
            status = json.loads(self.request("GET", "/api/status")[2])
            if status["state"] not in ("running", "cancelling"):
                return status
            time.sleep(0.05)
        self.fail("inspection did not finish")

    def test_page_and_security_headers(self):
        status, headers, _ = self.request("GET", "/", auth=False)
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertNotIn("access-control-allow-origin", headers)
        self.assertIn("HttpOnly", self.set_cookie)
        self.assertIn("SameSite=strict", self.set_cookie)
        self.assertNotIn(self.secret, self.set_cookie)
        self.assertEqual(self.request("GET", "/docs", auth=False)[0], 404)
        self.assertEqual(self.request("GET", "/static/../service.py", auth=False)[0], 404)

    def test_request_protections(self):
        cases = [
            ({"Host": "evil.test"}, 403), ({"Host": f"localhost:{self.port}"}, 403),
            ({"Origin": "https://evil.test"}, 403), ({"Origin": None}, 403),
            ({"Sec_Fetch_Site": "cross-site"}, 403), ({"X_RepoGuard_Secret": None}, 403),
            ({"X_RepoGuard_Secret": "wrong"}, 403), ({"Cookie": None}, 403),
            ({"Cookie": f"{service.COOKIE}=wrong"}, 403), ({"Content_Type": "text/plain"}, 415),
        ]
        for overrides, expected in cases:
            status, _, body = self.request("POST", "/api/inspect", {"url": URL}, **overrides)
            self.assertEqual(status, expected, overrides)
            self.assertNotIn(self.secret.encode(), body)
        self.assertEqual(self.request("GET", "/", auth=False, Sec_Fetch_Site="cross-site")[0], 403)
        self.assertEqual(self.request("OPTIONS", "/api/inspect")[0], 405)
        self.assertEqual(self.request("GET", f"/api/status?secret={self.secret}")[0], 400)
        self.assertEqual(self.request("POST", "/api/inspect", {"url": URL, "path": "/"})[0], 400)
        self.assertEqual(self.request("POST", "/api/inspect", b"not json")[0], 400)
        self.assertEqual(self.request("POST", "/api/inspect", {"url": "http://127.0.0.1/"})[0], 400)
        self.assertEqual(self.request("POST", "/api/inspect", {"url": "x" * 9000})[0], 413)
        self.inspector.assert_not_called()

    def test_rate_limit(self):
        with mock.patch.object(service, "RATE_LIMIT", 2):
            codes = [self.request("GET", "/api/status")[0] for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_successful_and_incomplete_reports_match_cli(self):
        for folder in ("clean", "canary"):
            report = inspect_folder(FIXTURES / folder)
            self.inspector.return_value = report
            self.assertEqual(self.request("POST", "/api/inspect", {"url": URL})[0], 200)
            status = self.wait_done()
            self.assertEqual(status["report"], view(report))
            self.assertIn(status["report"]["outcome"], render(report))
            self.assertEqual(len(status["report"]["coverage"]), 4)
        self.assertEqual(status["report"]["outcome"], "SCAN INCOMPLETE")
        self.assertTrue(status["report"]["incomplete"])

    def test_cancellation_reaches_worker_and_cleans_up(self):
        work = self.base / "work"
        work.mkdir()
        net = FakeNet(github_routes(tarball({"a.py": "x = 1\n"})))
        started = threading.Event()
        self.inspector.side_effect = lambda url, cancel, on_progress: inspect_url(
            url, cancel=cancel, on_progress=on_progress, client_factory=net.client, workspace_base=work)

        def stuck_worker():
            started.set()
            import sys
            return [sys.executable, "-I", "-c", "import time; time.sleep(60)"]

        with mock.patch("repoguard.workers.inspection._worker_command", stuck_worker):
            self.request("POST", "/api/inspect", {"url": URL})
            self.assertTrue(started.wait(5))
            self.assertEqual(self.request("POST", "/api/inspect", {"url": URL})[0], 409)
            self.assertEqual(json.loads(self.request("GET", "/api/status")[2])["message"], "Inspecting files")
            self.request("POST", "/api/cancel", {})
            self.assertEqual(self.wait_done()["state"], "cancelled")
        self.assertEqual(list(work.iterdir()), [])

    def test_cancellation_during_stalled_download(self):
        work = self.base / "work"
        work.mkdir()
        stalled = threading.Event()
        routes = github_routes(b"")
        archive = next(k for k in routes if "codeload" in k)

        def stall(headers):
            stalled.set()
            time.sleep(0.5)  # stands in for a blocked network read
            return 200, tarball({"a.py": "x = 1\n"}), {}

        routes[archive] = stall
        net = FakeNet(routes)
        self.inspector.side_effect = lambda url, cancel, on_progress: inspect_url(
            url, cancel=cancel, on_progress=on_progress, client_factory=net.client, workspace_base=work)
        with mock.patch("repoguard.session.inspect_folder") as worker:
            self.request("POST", "/api/inspect", {"url": URL})
            self.assertTrue(stalled.wait(5))
            self.request("POST", "/api/cancel", {})
            self.assertEqual(self.wait_done()["state"], "cancelled")
            worker.assert_not_called()
        self.assertEqual(list(work.iterdir()), [])

    def test_reference_status_is_read_only(self):
        self.assertEqual(self.request("GET", "/api/reference", auth=False)[0], 403)
        rows = json.loads(self.request("GET", "/api/reference")[2])["datasets"]
        self.assertEqual({r["state"] for r in rows}, {"missing"})
        with mock.patch.dict("os.environ", {"REPOGUARD_REFERENCE_DIR": str(self.reference(age_days=10))}):
            rows = json.loads(self.request("GET", "/api/reference")[2])["datasets"]
            states = {(r["capability"], r["ecosystem"]): r["state"] for r in rows}
            self.assertEqual(states[("Vulnerability", "PyPI")], "fresh")
            self.assertEqual(states[("Malicious-package", "PyPI")], "outdated")
            self.assertEqual(states[("Vulnerability", "crates.io")], "missing")
            work = self.base / "work"
            work.mkdir()
            net = FakeNet(github_routes(tarball({"requirements.txt": "fixture-lib==1.2.0\n"})))
            self.inspector.side_effect = lambda url, cancel, on_progress: inspect_url(
                url, cancel=cancel, on_progress=on_progress, client_factory=net.client, workspace_base=work)
            self.request("POST", "/api/inspect", {"url": URL})
            self.assertIn("GHSA-test-0001", json.dumps(self.wait_done()["report"]))
        self.assertEqual(self.request("POST", "/api/reference", {})[0], 405)

    def test_quit(self):
        self.assertEqual(self.request("POST", "/api/quit", {})[0], 200)
        self.assertTrue(self.quit.is_set())

    def test_frontend_renders_text_only(self):
        web = Path(service.__file__).parent
        script = (web / "static/app.js").read_text()
        for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(unsafe, script)
        assets = "".join(p.read_text() for p in [web / "page.html", *(web / "static").iterdir()])
        self.assertEqual(re.findall(r"(?:src|href)=\"(https?:)?//", assets), [])
        self.assertNotIn("prefers-color-scheme", assets)
        self.write("a.py", "eval('<img src=x onerror=alert(1)>')\n")
        data = view(self.scan())
        self.assertIn("<img src=x onerror=alert(1)>", json.dumps(data))
