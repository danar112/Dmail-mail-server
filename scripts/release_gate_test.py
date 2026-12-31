import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import release_gate


class ReleaseGateTests(unittest.TestCase):
    def test_hotfix_marker_bypasses_cadence(self):
        self.assertTrue(release_gate.is_hotfix_release("Security fix [hotfix]"))
        message = release_gate.evaluate_cadence(1, 7, "urgent [HOTFIX]")
        self.assertIn("bypassed", message)

    def test_cadence_requires_minimum_changes(self):
        with self.assertRaises(release_gate.GateError):
            release_gate.evaluate_cadence(6, 7, "normal release", previous_tag="v0.4.0-alpha.31")
        message = release_gate.evaluate_cadence(
            7, 7, "normal release", previous_tag="v0.4.0-alpha.31"
        )
        self.assertIn("satisfy the 7-change", message)

    def test_cadence_first_release_skips_count(self):
        message = release_gate.evaluate_cadence(None, 7, "")
        self.assertIn("first release", message)

    def test_git_change_count_between_tags(self):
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
            (root / "file.txt").write_text("one\n")
            git("add", "file.txt")
            git("commit", "-qm", "one")
            git("tag", "v0.4.0-alpha.31")
            for number in range(2, 9):
                (root / "file.txt").write_text(f"{number}\n")
                git("commit", "-qam", str(number))
            self.assertEqual(release_gate.previous_release_tag(root, "v0.4.0-alpha.32"), "v0.4.0-alpha.31")
            self.assertEqual(release_gate.commit_count(root, "v0.4.0-alpha.31"), 7)

    def test_evaluate_check_runs_pending_and_failed(self):
        runs = [
            {"name": "Rust checks", "status": "completed", "conclusion": "success"},
            {"name": "Web checks", "status": "in_progress", "conclusion": None},
            {"name": "Script checks", "status": "completed", "conclusion": "failure"},
        ]
        failed, pending = release_gate.evaluate_check_runs(
            runs, ["Rust checks", "Web checks", "Script checks", "Secret scan"]
        )
        self.assertIn("Script checks (failure)", failed)
        self.assertIn("Web checks", pending)
        self.assertIn("Secret scan", pending)

    def test_wait_for_checks_retries_until_success(self):
        snapshots = [
            [{"name": "Rust checks", "status": "in_progress", "conclusion": None}],
            [{"name": "Rust checks", "status": "completed", "conclusion": "success"}],
        ]
        calls = []

        def fetch(repo: str, commit: str, token: str):
            calls.append((repo, commit, token))
            return snapshots[min(len(calls) - 1, len(snapshots) - 1)]

        ticks = iter([0.0, 1.0, 2.0])
        message = release_gate.wait_for_required_checks(
            "danar112/Dmail-mail-server",
            "abc123",
            "token",
            ["Rust checks"],
            timeout=10,
            interval=0,
            fetch=fetch,
            clock=lambda: next(ticks),
            sleep=lambda _: None,
        )
        self.assertIn("passed", message)
        self.assertGreaterEqual(len(calls), 2)

    def test_wait_for_checks_times_out(self):
        def fetch(repo: str, commit: str, token: str):
            return [{"name": "Rust checks", "status": "in_progress", "conclusion": None}]

        ticks = iter([0.0, 11.0])
        with self.assertRaises(release_gate.GateError):
            release_gate.wait_for_required_checks(
                "danar112/Dmail-mail-server",
                "abc123",
                "token",
                ["Rust checks"],
                timeout=10,
                interval=0,
                fetch=fetch,
                clock=lambda: next(ticks),
                sleep=lambda _: None,
            )


if __name__ == "__main__":
    unittest.main()
