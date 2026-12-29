import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import generate_notice


class GenerateNoticeTests(unittest.TestCase):
    def test_renders_cargo_and_npm_tables(self):
        rendered = generate_notice.render_notice(
            [("axum", "0.8.9", "MIT", "https://github.com/tokio-rs/axum")],
            [("svelte", "5.57.3", "MIT", "https://www.npmjs.com/package/svelte")],
        )
        self.assertIn("# Third-Party Notices", rendered)
        self.assertIn("Stalwart Community Edition", rendered)
        self.assertIn("AGPL-3.0", rendered)
        self.assertIn("| axum | 0.8.9 | MIT | <https://github.com/tokio-rs/axum> |", rendered)
        self.assertIn("| svelte | 5.57.3 | MIT | <https://www.npmjs.com/package/svelte> |", rendered)
        self.assertIn("debian:bookworm-slim", rendered)

    def test_escapes_table_delimiters(self):
        rendered = generate_notice.render_notice(
            [("crate", "1.0.0", "MIT OR Apache-2.0", "https://example.test/a|b")],
            [],
        )
        self.assertIn("https://example.test/a\\|b", rendered)

    def test_generated_notice_is_committed_and_current_shape(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        notice = (root / "NOTICE").read_text()
        for required in (
            "Stalwart Community Edition",
            "Rust dependencies",
            "JavaScript dependencies",
            "| axum |",
            "| svelte |",
        ):
            self.assertIn(required, notice)

    def test_npm_lock_loader_skips_root_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            web = root / "apps" / "web"
            web.mkdir(parents=True)
            (web / "package-lock.json").write_text(
                """{
                  "packages": {
                    "": {"name": "dmail-web", "version": "0.0.0"},
                    "node_modules/demo": {"version": "1.2.3", "license": "MIT"}
                  }
                }"""
            )
            self.assertEqual(
                generate_notice.load_npm_packages(root),
                [("demo", "1.2.3", "MIT", "https://www.npmjs.com/package/demo")],
            )


if __name__ == "__main__":
    unittest.main()
