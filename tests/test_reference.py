import base64
import hashlib
import io
import json
import zipfile
from datetime import timedelta
from email.utils import format_datetime
from unittest import mock

from helpers import PREFIX_SOURCE, REGISTRY, FolderCase, registry_entry
from repoguard.reference import store, update
from repoguard.reference.convert import ConvertLimits, convert_archive, cvss3_score
from repoguard.reference.sources import (
    LICENSES, MALICIOUS, VULNERABILITIES, ReferenceDataError, git_blob_sha, parse_registry,
)
from repoguard.retrieve.policy import RetrievalError, host_allowed
from test_retrieval import FakeNet, ok

REV = "b" * 40


def osv(record_id, eco="PyPI", name="pkg", **extra):
    source = LICENSES.get(PREFIX_SOURCE.get(record_id.split("-")[0], ""))
    link = source.link if source else "https://example.org/x/"
    record = {"id": record_id, "modified": "2026-12-01T00:00:00Z", "published": "2026-11-01T00:00:00Z",
              "summary": "Example", "affected": [{
                  "package": {"ecosystem": eco, "name": name},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
                  "database_specific": {"source": link + record_id + ".json"}}]}
    record.update(extra)
    return record


def archive(records, extra=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for r in records:
            z.writestr(f"{r['id']}.json", json.dumps(r))
        for name, body in extra:
            z.writestr(name, body)
    return buffer.getvalue()


def registry_routes(raw=REGISTRY, blob=None):
    return {
        f"{update.REGISTRY_REPO}/commits/master": ok(REV.encode()),
        f"{update.REGISTRY_REPO}/contents/source.yaml?ref={REV}": ok({
            "type": "file", "path": "source.yaml", "encoding": "base64", "size": len(raw),
            "sha": blob or git_blob_sha(raw), "content": base64.b64encode(raw).decode()}),
    }


def archive_route(body, md5=None):
    md5 = md5 or base64.b64encode(hashlib.md5(body).digest()).decode()
    return 200, body, {"x-goog-hash": f"crc32c=AAAA,md5={md5}",
                       "Last-Modified": format_datetime(store.now(), usegmt=True)}


class RegistryTests(FolderCase):
    def test_classification(self):
        r = parse_registry(REGISTRY)
        self.assertEqual(r.classify("GHSA-1", "npm")[0].capability, VULNERABILITIES)
        self.assertEqual(r.classify("MAL-1", "npm")[0].capability, MALICIOUS)
        self.assertEqual(r.classify("ZZZ-1", "npm")[1:], ("unknown_source", (VULNERABILITIES, MALICIOUS)))
        self.assertEqual(r.classify("PYSEC-1", "npm")[1:], ("ecosystem_mismatch", (VULNERABILITIES,)))
        self.assertEqual(r.classify("UNR-1", "npm")[1:], ("unverified_license", (VULNERABILITIES,)))

    def test_ambiguous_and_moved_sources(self):
        raw = REGISTRY + registry_entry("other", "GH", ["*"], "https://e.org/r", "https://e.org/").encode()
        self.assertEqual(parse_registry(raw).classify("GHSA-1", "npm")[1], "ambiguous_source")
        moved = registry_entry("ghsa", "GHSA-", ["*"], "https://evil.example/r.git").encode()
        self.assertEqual(parse_registry(moved).classify("GHSA-1", "npm")[1], "unverified_license")

    def test_rejects_unexpected_yaml(self):
        for raw in (b"", b"- name: &a 'x'\n", REGISTRY + b"    nested: 'x'\n", b"\xff",
                    REGISTRY + registry_entry("ghsa", "X-", ["*"]).encode()):
            with self.assertRaises(ReferenceDataError):
                parse_registry(raw)


class ConvertTests(FolderCase):
    def convert(self, body, eco="PyPI", **limits):
        path = self.base / "a.zip"
        path.write_bytes(body)
        return convert_archive(path, eco, parse_registry(REGISTRY), ConvertLimits(**limits))

    def test_splits_and_preserves_fields(self):
        record = osv("GHSA-a", aliases=["CVE-1"], related=["GHSA-z"],
                     severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                     database_specific={"cwe_ids": ["CWE-79"]})
        second = json.loads(json.dumps(record["affected"][0]))
        second["package"]["name"] = "Other_Pkg"
        second["versions"] = ["1.0"]
        second["ranges"].append({"type": "GIT", "repo": "https://r", "events": [{"introduced": "abc"}]})
        foreign = json.loads(json.dumps(second))
        foreign["package"]["ecosystem"] = "npm"
        repo_only = {"ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}], "versions": ["v1.0"]}
        record["affected"] += [second, foreign, repo_only]
        result = self.convert(archive([record, osv("MAL-1"), osv("PYSEC-1", withdrawn="2026-01-01")]))
        vuln, mal = result.datasets[VULNERABILITIES], result.datasets[MALICIOUS]
        self.assertEqual((vuln.records, vuln.entries, mal.records, result.withdrawn), (1, 2, 1, 1))
        entry = vuln.packages["other-pkg"][0]
        self.assertEqual(entry["aliases"], ["CVE-1"])
        self.assertEqual(entry["related"], ["GHSA-z"])
        self.assertEqual(entry["cwe"], ["CWE-79"])
        self.assertEqual(entry["severity"], "critical")
        self.assertEqual(entry["source"], "ghsa")
        self.assertEqual(entry["versions"], ["1.0"])
        self.assertEqual(entry["ranges"][1]["repo"], "https://r")
        self.assertEqual(entry["published"], "2026-11-01T00:00:00Z")
        self.assertNotIn("unresolved", entry)
        self.assertEqual(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)

    def test_exclusions_are_counted(self):
        conflict = osv("GHSA-c")
        conflict["affected"][0]["database_specific"]["source"] = "https://evil.example/x"
        missing = osv("GHSA-m")
        del missing["affected"][0]["database_specific"]
        licensed = osv("GHSA-l", database_specific={"license": "CC-BY-NC-4.0"})
        broken = osv("GHSA-b", affected="nope")
        git = osv("GHSA-g", name="gitpkg")
        git["affected"][0]["ranges"] = [{"type": "GIT", "events": [{"introduced": "abc"}]}]
        body = archive([conflict, missing, licensed, broken, git, osv("OSV-1"), osv("UNR-1"), osv("ZZZ-1")],
                       [("MAL-x.json", b"{bad")])
        result = self.convert(body)
        vuln, mal = result.datasets[VULNERABILITIES], result.datasets[MALICIOUS]
        self.assertEqual(dict(vuln.excluded), {"source_conflict": 1, "source_missing": 1, "record_license": 1,
                                               "malformed_record": 1, "ecosystem_mismatch": 1,
                                               "unverified_license": 1, "unknown_source": 1})
        self.assertEqual(dict(mal.excluded), {"unknown_source": 1, "malformed_record": 1})
        self.assertEqual(vuln.unresolved, 1)
        self.assertTrue(vuln.packages["gitpkg"][0]["unresolved"])

    def test_archive_safety_limits(self):
        good = [osv("GHSA-a"), osv("GHSA-b")]
        for body, limits in ((archive(good, [("../GHSA-x.json", b"{}")]), {}),
                             (archive(good, [("dir/GHSA-x.json", b"{}")]), {}),
                             (archive(good, [("run.sh", b"x")]), {}),
                             (b"not a zip", {}),
                             (archive([]), {}),
                             (archive(good), {"max_entries": 1}),
                             (archive(good), {"max_total_bytes": 100}),
                             (archive(good), {"max_records": 1}),
                             (archive(good), {"max_output_bytes": 10}),
                             (archive(good), {"max_memory_bytes": 1})):
            with self.assertRaises(ReferenceDataError, msg=limits):
                self.convert(body, **limits)
        result = self.convert(archive(good), max_record_bytes=10)
        self.assertEqual(result.datasets[VULNERABILITIES].excluded["oversized_record"], 2)


class UpdateTests(FolderCase):
    def setUp(self):
        super().setUp()
        self.root = self.base / "ref"

    def net(self, **overrides):
        routes = registry_routes()
        for eco in ("PyPI", "npm", "crates.io"):
            routes[update.archive_url(eco)] = overrides.get(
                eco, archive_route(archive([osv("GHSA-a", eco), osv("MAL-1", eco)])))
        return FakeNet(routes)

    def run_update(self, net, ecosystems=None):
        return update.update_reference(ecosystems, self.root, client_factory=net.client)

    def test_update_records_registry_snapshot(self):
        results = self.run_update(self.net())
        self.assertTrue(all(r.ok for r in results), results)
        manifest = store.read_manifest(self.root)
        ref = manifest["datasets"][VULNERABILITIES]["PyPI"]["provenance"]["registry"]
        self.assertEqual(ref["revision"], REV)
        self.assertEqual((self.root / store.registry_name(ref["sha256"])).read_bytes(), REGISTRY)
        view = store.ReferenceStore(self.root).get(MALICIOUS, "crates.io")
        self.assertEqual(view.state, "fresh")
        self.assertIn("pkg", view.packages)
        self.assertEqual({r["state"] for r in store.status(self.root)}, {"fresh"})

    def test_partial_failure_keeps_previous_data(self):
        self.run_update(self.net())
        before = store.read_manifest(self.root)["datasets"]
        later = store.now().replace(microsecond=0) + timedelta(hours=2)
        net = self.net(npm=archive_route(archive([osv("GHSA-a", "npm")]), md5="AAAA"))
        with mock.patch.object(store, "now", return_value=later):
            results = self.run_update(net, ["PyPI", "npm"])
        self.assertEqual([r.ok for r in results], [True, False])
        after = store.read_manifest(self.root)["datasets"]
        for cap in (VULNERABILITIES, MALICIOUS):
            self.assertEqual(after[cap]["npm"], before[cap]["npm"])
            self.assertEqual(after[cap]["crates.io"], before[cap]["crates.io"])
            self.assertNotEqual(after[cap]["PyPI"]["provenance"]["downloaded"],
                                before[cap]["PyPI"]["provenance"]["downloaded"])
        self.assertEqual(len(list(self.root.glob("*.json"))), 7)
        self.assertEqual(store.ReferenceStore(self.root).get(VULNERABILITIES, "npm").state, "fresh")

    def pypi(self, records, extra=()):
        return self.net(PyPI=archive_route(archive(records, extra)))

    def later(self, **delta):
        return mock.patch.object(store, "now", return_value=store.now().replace(microsecond=0) + timedelta(**delta))

    def entry(self, capability):
        return store.read_manifest(self.root)["datasets"].get(capability, {}).get("PyPI")

    def test_nonempty_update_replaces_both_datasets(self):
        self.run_update(self.net(), ["PyPI"])
        before = {cap: self.entry(cap) for cap in (VULNERABILITIES, MALICIOUS)}
        with self.later(hours=2):
            result = self.run_update(self.pypi([osv("GHSA-b", name="new-v"), osv("MAL-2", name="new-m")]),
                                     ["PyPI"])[0]
        self.assertTrue(result.ok, result.message)
        self.assertEqual(result.message, "PyPI: updated 1 vulnerability records and 1 malicious-package records.")
        ref = store.ReferenceStore(self.root, store.now() + timedelta(hours=3))
        for cap, name in ((VULNERABILITIES, "new-v"), (MALICIOUS, "new-m")):
            self.assertIn(name, ref.get(cap, "PyPI").packages)
            self.assertNotEqual(self.entry(cap)["provenance"]["downloaded"], before[cap]["provenance"]["downloaded"])

    def test_empty_malicious_update_keeps_previous_dataset(self):
        self.run_update(self.net(), ["PyPI"])
        before = self.entry(MALICIOUS)
        body = (self.root / before["file"]).read_bytes()
        cases = (([osv("GHSA-b")], (), ""),
                 ([osv("GHSA-b"), osv("MAL-2", withdrawn="2026-01-01")], (), ""),
                 ([osv("GHSA-b")], [("MAL-x.json", b"{bad")], "(1 excluded)"))
        for records, extra, detail in cases:
            with self.subTest(detail=detail, count=len(records)), self.later(hours=2):
                result = self.run_update(self.pypi(records, extra), ["PyPI"])[0]
                self.assertFalse(result.ok)
                self.assertIn("Malicious-package update failed.", result.message)
                self.assertIn("Previous malicious-package data was kept.", result.message)
                self.assertIn(detail, result.message)
                self.assertEqual(self.entry(MALICIOUS), before)
                self.assertEqual((self.root / before["file"]).read_bytes(), body)
                self.assertEqual(len(list(self.root.glob("*.json"))), 3)

    def test_vulnerability_data_updates_without_malicious_data(self):
        self.run_update(self.net(), ["PyPI"])
        vuln, mal = self.entry(VULNERABILITIES), self.entry(MALICIOUS)
        with self.later(hours=2):
            net = self.pypi([osv("GHSA-b", name="new-v")])
            net.routes.update(registry_routes(REGISTRY + b"\n"))
            result = self.run_update(net, ["PyPI"])[0]
        self.assertFalse(result.ok)
        self.assertTrue(result.message.startswith("PyPI: updated 1 vulnerability records."))
        after = self.entry(VULNERABILITIES)
        self.assertNotEqual(after["provenance"]["downloaded"], vuln["provenance"]["downloaded"])
        self.assertNotEqual(after["provenance"]["registry"]["sha256"], mal["provenance"]["registry"]["sha256"])
        self.assertEqual(self.entry(MALICIOUS), mal)
        ref = store.ReferenceStore(self.root, store.now() + timedelta(hours=3))
        self.assertIn("new-v", ref.get(VULNERABILITIES, "PyPI").packages)
        self.assertIn("pkg", ref.get(MALICIOUS, "PyPI").packages)

    def test_empty_vulnerability_update_keeps_previous_dataset(self):
        self.run_update(self.net(), ["PyPI"])
        vuln, mal = self.entry(VULNERABILITIES), self.entry(MALICIOUS)
        with self.later(hours=2):
            result = self.run_update(self.pypi([osv("MAL-2")]), ["PyPI"])[0]
        self.assertFalse(result.ok)
        self.assertIn("Previous vulnerability data was kept.", result.message)
        self.assertEqual(self.entry(VULNERABILITIES), vuln)
        self.assertNotEqual(self.entry(MALICIOUS), mal)

    def test_first_update_with_empty_dataset_leaves_it_missing(self):
        result = self.run_update(self.pypi([osv("GHSA-a")]), ["PyPI"])[0]
        self.assertFalse(result.ok)
        self.assertIn("No data was stored", result.message)
        self.assertIsNone(self.entry(MALICIOUS))
        self.assertEqual(list(self.root.glob("malicious-*.json")), [])
        ref = store.ReferenceStore(self.root)
        self.assertEqual(ref.get(MALICIOUS, "PyPI").state, "missing")
        self.assertEqual(ref.get(VULNERABILITIES, "PyPI").state, "fresh")
        self.assertTrue(self.run_update(self.net(), ["PyPI"])[0].ok)
        self.assertEqual(store.ReferenceStore(self.root).get(MALICIOUS, "PyPI").state, "fresh")

    def test_empty_update_does_not_refresh_stale_or_damaged_data(self):
        self.run_update(self.net(), ["PyPI"])
        before = self.entry(MALICIOUS)
        with self.later(days=8):
            self.assertFalse(self.run_update(self.pypi([osv("GHSA-b")]), ["PyPI"])[0].ok)
            states = {r["capability"]: r for r in store.status(self.root) if r["ecosystem"] == "PyPI"}
        self.assertEqual(states["Vulnerability"]["state"], "fresh")
        self.assertEqual(states["Malicious-package"]["state"], "outdated")
        self.assertEqual(states["Malicious-package"]["updated"], before["provenance"]["downloaded"])
        (self.root / before["file"]).write_bytes(b"damaged")
        result = self.run_update(self.pypi([osv("GHSA-c", name="new-v")]), ["PyPI"])[0]
        self.assertFalse(result.ok)
        self.assertIn("damaged", result.message)
        self.assertEqual(self.entry(MALICIOUS), before)
        ref = store.ReferenceStore(self.root)
        self.assertEqual(ref.get(MALICIOUS, "PyPI").state, "damaged")
        self.assertIn("new-v", ref.get(VULNERABILITIES, "PyPI").packages)

    def test_fully_empty_update_keeps_data_and_timestamps(self):
        self.run_update(self.net(), ["PyPI"])
        before = (self.root / store.MANIFEST).read_bytes()
        withdrawn = [osv("GHSA-b", withdrawn="2026-01-01"), osv("MAL-2", withdrawn="2026-01-01")]
        with self.later(hours=2):
            result = self.run_update(self.pypi(withdrawn), ["PyPI"])[0]
        self.assertFalse(result.ok)
        self.assertIn("no usable records", result.message)
        self.assertEqual((self.root / store.MANIFEST).read_bytes(), before)

    def test_failed_validation_keeps_manifest(self):
        self.run_update(self.net(), ["PyPI"])
        before = (self.root / store.MANIFEST).read_bytes()
        with mock.patch.object(store, "read_dataset", side_effect=ValueError):
            self.assertFalse(self.run_update(self.net(), ["PyPI"])[0].ok)
        self.assertEqual((self.root / store.MANIFEST).read_bytes(), before)

    def test_registry_failure_stops_update(self):
        net = self.net()
        net.routes.update(registry_routes(blob="0" * 40))
        with self.assertRaises(ReferenceDataError):
            self.run_update(net)
        self.assertFalse((self.root / store.MANIFEST).exists())
        with self.assertRaises(RetrievalError):
            self.run_update(FakeNet({}))
        with self.assertRaises(ReferenceDataError):
            self.run_update(net, ["Go"])

    def test_freshness_uses_older_timestamp(self):
        now = store.now()
        p = {"downloaded": store.stamp(now), "source_timestamp": store.stamp(now - timedelta(days=10))}
        self.assertTrue(store.freshness(VULNERABILITIES, p, now)[1])
        self.assertFalse(store.freshness(MALICIOUS, p, now)[1])

    def test_hosts(self):
        self.assertTrue(host_allowed("osv", "osv-vulnerabilities.storage.googleapis.com"))
        self.assertFalse(host_allowed("osv", "storage.googleapis.com"))
        self.assertFalse(host_allowed("osv-registry", "codeload.github.com"))
