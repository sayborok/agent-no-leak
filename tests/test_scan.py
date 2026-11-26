import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import scan  # noqa: E402


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = scan.load_rules(scan.DEFAULT_RULES_PATH)
        cls.allowlist = [s.lower() for s in cls.rules["allowlist_substrings"]]
        cls.secret_rules = scan.compile_rules(cls.rules, include_pii=False)
        cls.all_rules = scan.compile_rules(cls.rules, include_pii=True)

    def test_detects_provider_keys(self):
        # Assemble synthetic tokens dynamically so git secret scanners don't flag test fixtures
        samples = [
            ("openai-key", "key = '" + "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx123456" + "'"),
            ("anthropic-key", "ANTHROPIC_API_KEY=" + "sk-" + "ant-api03-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ123456"),
            ("aws-access-key", "aws_key = '" + "AKIA" + "9X8Y7Z6W5V4U3T2S" + "'"),
            ("github-token", "token=" + "ghp_" + "9kLmNoPqRsTuVwXyZ0123456789AbCdEfGhI"),
            ("google-api-key", "MAPS_KEY=" + "AIza" + "SyD9x8c7v6b5n4m3k2j1h0g9f8d7s6a5p4o"),
            ("stripe-key", "STRIPE=" + "sk_" + "live_" + "51Nx8c7v6b5n4m3k2j1h0g9f8d7s6a5p"),
            ("slack-token", "SLACK=" + "xox" + "b-" + "123456789012-123456789012-aBcDeFgHiJkLmNoPqRsTuVwX"),
            ("db-connection-string", "DATABASE_URL=postgres://admin:S3cr3tP4ss!@db.internal:5432/app"),  # no-leak:ignore
            ("db-connection-string", "REDIS_URL=redis://:s3cr3tP4ssword@localhost:6379/0"),  # no-leak:ignore
            ("generic-secret-assignment", "API_KEY=my_unquoted_secret_1234"),  # no-leak:ignore
            ("private-key", "-----BEGIN " + "RSA PRIVATE KEY-----"),
        ]
        for expected_id, line in samples:
            with self.subTest(rule=expected_id):
                hits = scan.scan_text(line, self.secret_rules, self.allowlist)
                ids = [h.rule_id for h in hits]
                self.assertIn(expected_id, ids)

    def test_ignores_placeholders_and_normal_code(self):
        benign = "\n".join(
            [
                'OPENAI_API_KEY="your_api_key_here"',
                'API_KEY="changeme_in_production_1234567890"',
                'SECRET_KEY="example_secret_value_1234567890"',
                'commit_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
                'request_id = "550e8400-e29b-41d4-a716-446655440000"',
                'endpoint = "https://api.service.internal/v2/webhooks/status"',
                "api_key = process.env.OPENAI_API_KEY",
                "secret_key = os.environ.get('SECRET_KEY')",
            ]
        )
        hits = scan.scan_text(benign, self.secret_rules, self.allowlist)
        self.assertEqual(hits, [])

    def test_inline_ignore_comment(self):
        line = "TOKEN=" + "ghp_" + "9kLmNoPqRsTuVwXyZ0123456789AbCdEfGhI  # no-leak:ignore"
        hits = scan.scan_text(line, self.secret_rules, self.allowlist)
        self.assertEqual(hits, [])

    def test_high_entropy_fallback(self):
        line = 'CUSTOM_SIGNING_SECRET = "9xK#mP2vL8qR4tN7wZ1bC5fJ0hD6yG3s"'  # no-leak:ignore
        hits = scan.scan_text(line, self.secret_rules, self.allowlist, enable_entropy=True)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].rule_id, "high-entropy-secret")

    def test_pii_disabled_by_default_and_enabled_with_flag(self):
        # Construct a valid 11-digit Turkish ID checksum for testing
        d = [1, 0, 0, 0, 0, 0, 0, 0, 1]
        d10 = ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10
        d11 = (sum(d) + d10) % 10
        valid_tr_id = "".join(str(x) for x in d + [d10, d11])

        text = "\n".join(
            [
                "Contact: alice.dev@acme.org",
                "Card: 4532-0151-1283-0366",
                "BadCard: 4532-0151-1283-0367",
                "SSN: 123-45-6789",
                f"TR: {valid_tr_id}",
                "Phone: +90 532 123 45 67",
            ]
        )

        # Without PII rules
        self.assertEqual(scan.scan_text(text, self.secret_rules, self.allowlist), [])

        # With PII rules
        hits = scan.scan_text(text, self.all_rules, self.allowlist)
        ids = [h.rule_id for h in hits]
        self.assertIn("pii-email", ids)
        self.assertIn("pii-credit-card", ids)
        self.assertEqual(ids.count("pii-credit-card"), 1)  # BadCard rejected by Luhn
        self.assertIn("pii-ssn", ids)
        self.assertIn("pii-tr-id", ids)
        self.assertIn("pii-phone", ids)

    def test_redaction_preserves_surrounding_text(self):
        fake_key = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWx123456"
        fake_gh = "ghp_" + "9kLmNoPqRsTuVwXyZ0123456789AbCdEfGhI"
        text = f"Use {fake_key} and {fake_gh} in headers.\n"

        hits = scan.scan_text(text, self.secret_rules, self.allowlist)
        redacted = scan.redact_text(text, hits, style="placeholder")
        self.assertEqual(
            redacted,
            "Use [REDACTED:openai-key] and [REDACTED:github-token] in headers.\n",
        )

        partial = scan.redact_text(text, hits, style="partial")
        self.assertNotIn(fake_key, partial)
        self.assertNotIn(fake_gh, partial)
        self.assertIn("sk-p...56", partial)

    def test_cli_stdin_json_and_exit_code(self):
        fake_key = "ghp_" + "9kLmNoPqRsTuVwXyZ0123456789AbCdEfGhI"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "scan.py"), "--stdin", "--json"],
            input=f"export GITHUB_TOKEN={fake_key}\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]["rule_id"], "github-token")
        self.assertNotIn(fake_key, proc.stdout)

    def test_cli_hook_mode_and_missing_path(self):
        fake_key = "ghp_" + "9kLmNoPqRsTuVwXyZ0123456789AbCdEfGhI"
        blocked = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "scan.py"), "--stdin", "--hook"],
            input=f"token={fake_key}\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(blocked.returncode, 2)
        self.assertEqual(blocked.stdout, "")
        self.assertIn("github-token", blocked.stderr)

        clean = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "scan.py"), "--stdin", "--hook"],
            input="hello world\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(clean.returncode, 0)
        self.assertEqual(clean.stdout, "")
        self.assertEqual(clean.stderr, "")

        missing = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "scan.py"), "does_not_exist.txt"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertIn("path not found", missing.stderr)


if __name__ == "__main__":
    unittest.main()
