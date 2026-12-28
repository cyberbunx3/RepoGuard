import json

from helpers import (FAKE_AWS_KEY, FAKE_DB_PASSWORD, FAKE_GITHUB_BODY, FAKE_GITHUB_TOKEN, FAKE_KEY_LINES,
                     FAKE_PASSWORD, FolderCase, fake_private_key, fake_settings, rules)
from repoguard.engine.model import Outcome


class SecretTests(FolderCase):
    def test_detects_and_masks_secrets(self):
        self.write("settings.py", fake_settings())
        self.write("server_key.txt", fake_private_key())
        report = self.scan()
        self.assertTrue({"secrets.provider_token", "secrets.private_key",
                         "secrets.hardcoded_credential", "secrets.connection_credentials"} <= rules(report))
        dumped = json.dumps(report.to_dict())
        for value in (FAKE_AWS_KEY, FAKE_GITHUB_TOKEN, FAKE_PASSWORD, FAKE_DB_PASSWORD,
                      FAKE_KEY_LINES[0][:16], FAKE_KEY_LINES[1][:20]):
            self.assertNotIn(value, dumped)
        self.assertEqual(report.outcome, Outcome.HIGH_RISK)

    def test_masks_secrets_in_other_categories(self):
        self.write("a.py", f'import os\nos.system("login {FAKE_GITHUB_TOKEN}")\n')
        report = self.scan()
        self.assertIn("code.shell_command", rules(report))
        self.assertNotIn(FAKE_GITHUB_BODY, json.dumps(report.to_dict()))

    def test_sensitive_file_and_placeholders(self):
        self.write(".env", "API_KEY=your_api_key_here\nPASSWORD=${PASSWORD}\n")
        self.write(".env.example", "X=1\n")
        report = self.scan()
        self.assertEqual([f.file for f in report.findings], [".env"])
        self.assertEqual(rules(report), {"secrets.sensitive_file"})
