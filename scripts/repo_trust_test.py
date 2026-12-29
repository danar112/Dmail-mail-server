import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent

REQUIRED_TRUST_FILES = (
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "NOTICE",
    "docs/architecture.md",
    "docs/threat-model.md",
    "docs/repository-security.md",
    "docs/adr/README.md",
    "docs/adr/0001-stalwart-unmodified-via-jmap.md",
    "docs/adr/0002-rust-axum-sqlite-sveltekit.md",
    "docs/adr/0003-host-side-updater-signed-releases.md",
    "docs/adr/0004-soft-ram-policy-and-benchmark-harness.md",
    "docs/adr/0005-backups-secret-encryption-and-restore.md",
    ".github/dependabot.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
    ".github/ISSUE_TEMPLATE/feature_request.yml",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/security.yml",
    ".github/workflows/release.yml",
)

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


class RepositoryTrustTests(unittest.TestCase):
    def test_required_trust_files_exist(self):
        missing = [path for path in REQUIRED_TRUST_FILES if not (ROOT / path).is_file()]
        self.assertEqual(missing, [])

    def test_entrypoints_link_trust_documentation(self):
        readme = (ROOT / "README.md").read_text()
        for target in (
            "docs/architecture.md",
            "docs/threat-model.md",
            "docs/repository-security.md",
            "docs/adr/README.md",
            "NOTICE",
            "SECURITY.md",
            "CONTRIBUTING.md",
        ):
            self.assertIn(target, readme)
        security = (ROOT / "SECURITY.md").read_text()
        self.assertIn("docs/threat-model.md", security)
        self.assertIn("docs/repository-security.md", security)
        contributing = (ROOT / "CONTRIBUTING.md").read_text()
        self.assertIn("docs/architecture.md", contributing)
        self.assertIn("docs/repository-security.md", contributing)
        self.assertIn("scripts/secret_scan.py", contributing)

    def test_local_markdown_links_resolve(self):
        markdown_files = [ROOT / "README.md", ROOT / "SECURITY.md", ROOT / "CONTRIBUTING.md"]
        markdown_files.extend(sorted((ROOT / "docs").rglob("*.md")))
        missing = []
        for markdown in markdown_files:
            text = markdown.read_text()
            for raw_target in LINK_RE.findall(text):
                target = raw_target.strip().strip("<>")
                if not target or target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                target = target.split("#", 1)[0].split("?", 1)[0]
                if not target:
                    continue
                resolved = (markdown.parent / target).resolve()
                try:
                    resolved.relative_to(ROOT)
                except ValueError:
                    missing.append(f"{markdown.relative_to(ROOT)} -> {raw_target} (outside repo)")
                    continue
                if not resolved.exists():
                    missing.append(f"{markdown.relative_to(ROOT)} -> {raw_target}")
        self.assertEqual(missing, [])

    def test_workflows_and_dependabot_cover_supply_chain(self):
        codeql = (ROOT / ".github/workflows/codeql.yml").read_text()
        for token in (
            "github/codeql-action/init@v4",
            "github/codeql-action/analyze@v4",
            "language: rust",
            "language: javascript-typescript",
            "language: python",
            "security-events: write",
        ):
            self.assertIn(token, codeql)

        security = (ROOT / ".github/workflows/security.yml").read_text()
        self.assertIn("scripts/secret_scan.py", security)
        self.assertIn("contents: read", security)

        dependabot = (ROOT / ".github/dependabot.yml").read_text()
        for ecosystem in (
            "package-ecosystem: cargo",
            "package-ecosystem: github-actions",
            "package-ecosystem: npm",
            "package-ecosystem: docker",
        ):
            self.assertIn(ecosystem, dependabot)

        release = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertIn("platforms: linux/amd64,linux/arm64", release)
        self.assertIn("registry: ghcr.io", release)
        self.assertIn("sbom: true", release)
        self.assertIn("provenance: mode=max", release)
        self.assertIn("DMAIL_RELEASE_SIGNING_KEY", release)
        self.assertIn("scripts/release_manifest.py", release)

    def test_notice_and_threat_model_cover_key_components(self):
        notice = (ROOT / "NOTICE").read_text()
        for token in (
            "Stalwart Community Edition",
            "AGPL-3.0",
            "## Rust dependencies",
            "## JavaScript dependencies",
            "| axum |",
            "| svelte |",
            "debian:bookworm-slim",
        ):
            self.assertIn(token, notice)

        threat_model = (ROOT / "docs/threat-model.md").read_text()
        for token in (
            "DMAIL_MASTER_KEY",
            "DMAIL_RELEASE_SIGNING_KEY",
            "Docker socket",
            "T1",
            "T17",
            "Residual risk",
        ):
            self.assertIn(token, threat_model)

    def test_architecture_and_adrs_are_linked(self):
        architecture = (ROOT / "docs/architecture.md").read_text()
        self.assertIn("docs/adr/", architecture)
        self.assertIn("threat-model.md", architecture)
        self.assertIn("repository-security.md", architecture)
        index = (ROOT / "docs/adr/README.md").read_text()
        for number in ("0001", "0002", "0003", "0004", "0005"):
            self.assertIn(f"{number}-", index)
            self.assertTrue(list((ROOT / "docs/adr").glob(f"{number}-*.md")))


if __name__ == "__main__":
    unittest.main()
