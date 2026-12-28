import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from repoguard import inspect_folder  # noqa: E402
from repoguard.engine.vulnerabilities.dependencies import normalize  # noqa: E402
from repoguard.reference import store  # noqa: E402
from repoguard.reference.sources import LICENSES, MALICIOUS, VULNERABILITIES, git_blob_sha  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
# Keep tests away from any reference data installed on this machine.
os.environ["REPOGUARD_REFERENCE_DIR"] = str(Path(tempfile.gettempdir()) / "repoguard-tests-no-reference")


def registry_entry(name, prefix, ecosystems, origin=None, link=None):
    lic = LICENSES.get(name)
    origin = origin or lic.origin
    link = link or lic.link
    key = "rest_api_url" if origin.endswith(".json") else "repo_url"
    prefixes = ", ".join(f"'{p}'" for p in ([prefix] if isinstance(prefix, str) else prefix))
    ecos = ",".join(f"'{e}'" for e in ecosystems)
    return (f"- name: '{name}'\n  type: 0\n  {key}: '{origin}'\n  db_prefix: [{prefixes}]\n"
            f"  accepted_ecosystems: [{ecos}] # comment\n  link: '{link}'\n\n")


REGISTRY = ("---\n" + registry_entry("ghsa", "GHSA-", ["*"]) + registry_entry("python", "PYSEC-", ["PyPI"])
            + registry_entry("rust", "RUSTSEC-", ["crates.io"]) + registry_entry("eef", "EEF-", ["Hex", "npm"])
            + registry_entry("malicious-packages", "MAL-", ["*"])
            + registry_entry("oss-fuzz-vulns", "OSV-", ["OSS-Fuzz"], "https://example.org/o.git", "https://example.org/o/")
            + registry_entry("unreviewed", "UNR-", ["*"], "https://example.org/u.git", "https://example.org/u/")).encode()
PREFIX_SOURCE = {"GHSA": "ghsa", "PYSEC": "python", "RUSTSEC": "rust", "EEF": "eef", "MAL": "malicious-packages"}


def build_store(root, data, age_days=0, excluded=None, exclusions=None):
    root.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(REGISTRY).hexdigest()
    (root / store.registry_name(digest)).write_bytes(REGISTRY)
    when = store.stamp(store.now() - timedelta(days=age_days))
    manifest = {"format": store.MANIFEST_FORMAT, "datasets": {}}
    for capability, key in ((VULNERABILITIES, "vulnerabilities"), (MALICIOUS, "malicious_packages")):
        if data.get(key) is None:
            continue
        manifest["datasets"][capability] = {}
        for eco in data["ecosystems"]:
            packages, sources = {}, {}
            for record in data[key]:
                if record["ecosystem"] != eco:
                    continue
                name = PREFIX_SOURCE[record["id"].split("-")[0]]
                entry = {k: v for k, v in record.items() if k != "ecosystem"} | {"source": name}
                packages.setdefault(normalize(eco, record["package"]), []).append(entry)
                lic = LICENSES[name]
                info = sources.setdefault(name, {"license": lic.spdx, "license_url": lic.url, "notice": lic.notice,
                                                 "verified": lic.verified, "records": 0})
                info["records"] += 1
            count = sum(len(v) for v in packages.values())
            scoped = [x for x in (exclusions or {}).get(capability, []) if x["ecosystem"] == eco]
            counts = dict((excluded or {}).get(capability, {}))
            unscoped = sum(counts.values())
            for reason in {x["id"]: x["reason"] for x in scoped}.values():
                counts[reason] = counts.get(reason, 0) + 1
            provenance = {"source_url": "https://example.org", "downloaded": when, "source_timestamp": when,
                          "records": count, "entries": count, "unresolved": 0, "withdrawn": 0,
                          "excluded": counts, "unscoped": unscoped, "sources": sources,
                          "registry": {"revision": "a" * 40, "blob": git_blob_sha(REGISTRY), "sha256": digest,
                                       "fetched": when}}
            sha = store.write_dataset(root, capability, eco, provenance, packages, scoped)
            name = store.dataset_name(capability, eco, sha)
            manifest["datasets"][capability][eco] = {"file": name, "sha256": sha, "provenance": provenance}
    (root / store.MANIFEST).write_bytes(store.encode(manifest))
    return root


# Fake credentials are joined at run time so no complete credential-like string is committed.
FAKE_AWS_KEY = "AK" + "IA" + "Q7W3E9R2T5Y8U1I4"
FAKE_GITHUB_BODY = "aB3dE5fG7hJ9kL1mN3" + "pQ5rS7tU9vW1xY3zA5"
FAKE_GITHUB_TOKEN = "gh" + "p_" + FAKE_GITHUB_BODY
FAKE_PASSWORD = "Tr0ub4dor" + "&3xK9"
FAKE_DB_PASSWORD = "Zq8vN2" + "pL6w"
FAKE_KEY_LINES = ("MIIEowIB" + "AAKCAQEA" + "fake" * 11 + "0000",
                  "ZmFrZWtleW1hdGVyaWFs" + "Zm9ydGVzdGluZ29ubHlmYWtla2V5bWF0ZXJpYWwwMDAw")


def fake_settings() -> str:
    return (f'AWS_KEY_ID = "{FAKE_AWS_KEY}"\n'
            f'GITHUB = "{FAKE_GITHUB_TOKEN}"\n'
            f'password = "{FAKE_PASSWORD}"\n'
            'DB = "' + "://".join(("postgres", f"admin:{FAKE_DB_PASSWORD}@db.internal.test/app")) + '"\n')


def fake_private_key() -> str:
    label = "RSA PRIVATE" + " KEY-----"
    return "\n".join((f"-----BEGIN {label}", *FAKE_KEY_LINES, f"-----END {label}", ""))


def rules(report):
    return {f.rule_id for f in report.findings}


class FolderCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.project = self.base / "project"
        self.project.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, content):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        return path

    def reference(self, data=None, **options):
        data = data or json.loads((FIXTURES / "reference.json").read_text())
        return build_store(self.base / "reference", data, **options)

    def scan(self, **kwargs):
        return inspect_folder(self.project, **kwargs)
