import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import secret_scan


class SecretScanTests(unittest.TestCase):
    def test_detects_provider_tokens(self):
        samples = [
            ("GitHub token", "ghp_" + "a" * 36),
            ("GitHub token", "github_pat_" + "A" * 24),
            ("AWS access key ID", "AKIA" + "A" * 16),
            ("Google API key", "AIza" + "b" * 35),
            ("Slack token", "xoxb-" + "1" * 12),
            ("Stripe live key", "sk_live_" + "c" * 24),
            ("npm access token", "npm_" + "d" * 36),
            ("PyPI upload token", "pypi-AgEIcHlwaS5vcmc" + "e" * 45),
            ("Docker personal access token", "dckr_pat_" + "f" * 24),
            ("OpenAI/Anthropic API key", "sk-proj-" + "g" * 32),
        ]
        for expected_name, sample in samples:
            with self.subTest(expected_name):
                findings = secret_scan.scan_text("example.txt", f"prefix {sample} suffix\n")
                self.assertTrue(
                    any(expected_name in finding for finding in findings),
                    findings,
                )

    def test_detects_private_key_block(self):
        block = "-----BEGIN " + "PRIVATE KEY-----"
        findings = secret_scan.scan_text("key.txt", block + "\nabc\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("private key block", findings[0])

    def test_inline_allow_marker_is_respected(self):
        block = "-----BEGIN " + "PRIVATE KEY-----"
        text = block + " secret-scan: allow\n"
        self.assertEqual(secret_scan.scan_text("fixture.txt", text), [])

    def test_ignores_placeholders_and_normal_text(self):
        safe = "DMAIL_SETUP_TOKEN=replace-me\nnpm publish test\nAKIA is a prefix\n"
        self.assertEqual(secret_scan.scan_text("README.md", safe), [])

    def test_forbidden_paths_allow_documented_examples(self):
        self.assertTrue(secret_scan.path_is_forbidden(".env"))
        self.assertTrue(secret_scan.path_is_forbidden("deploy/.env.production"))
        self.assertTrue(secret_scan.path_is_forbidden("certs/mail.key"))
        self.assertTrue(secret_scan.path_is_forbidden("secrets/id_ed25519"))
        self.assertTrue(secret_scan.path_is_forbidden("data/dmail.sqlite3"))
        self.assertFalse(secret_scan.path_is_forbidden(".env.example"))
        self.assertFalse(secret_scan.path_is_forbidden("docs/config.example"))
        self.assertFalse(secret_scan.path_is_forbidden("scripts/secret_scan.py"))

    def test_repository_has_no_findings(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        self.assertEqual(secret_scan.scan_repository(root), [])

    def test_history_scan_detects_added_secret_and_respects_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.test",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.test",
            }
            def git(*args: str) -> None:
                subprocess.run(["git", *args], cwd=root, check=True, env=env, capture_output=True)
            git("init", "-q")
            token = "ghp_" + "z" * 36
            (root / "leak.txt").write_text(f"token = {token}\n")
            git("add", "leak.txt")
            git("commit", "-qm", "add leak")
            findings = secret_scan.history_findings(root)
            self.assertEqual(len(findings), 1)
            self.assertIn("possible GitHub token", findings[0])
            (root / "leak.txt").write_text(f"token = {token} secret-scan: allow\n")
            git("commit", "-qam", "allow fixture")
            findings = secret_scan.history_findings(root)
            self.assertEqual(len(findings), 1)

    def test_history_scan_detects_forbidden_history_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            env = {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.test",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.test",
            }
            def git(*args: str) -> None:
                subprocess.run(["git", *args], cwd=root, check=True, env=env, capture_output=True)
            git("init", "-q")
            (root / ".env").write_text("DMAIL_MASTER_KEY=not-a-real-key\n")
            git("add", "-f", ".env")
            git("commit", "-qm", "commit env")
            findings = secret_scan.history_findings(root)
            self.assertTrue(any("forbidden" in finding for finding in findings), findings)


if __name__ == "__main__":
    unittest.main()
