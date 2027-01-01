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
    "deploy/README.md",
    "deploy/nginx/dmail.conf",
    "deploy/Caddyfile",
    "deploy/certbot-deploy-hook.sh",
    "deploy/dmail-cert-deploy.service",
    "deploy/dmail-cert-deploy.timer",
    "deploy/cloudpanel/README.md",
    "deploy/cloudpanel/nginx.conf",
    "rust-toolchain.toml",
    "deny.toml",
    ".nvmrc",
    ".githooks/pre-push",
    ".secret-scan-history-baseline.json",
    "scripts/release_gate.py",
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
        self.assertIn("./scripts/check.sh", contributing)
        self.assertIn("git config core.hooksPath .githooks", contributing)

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

    def test_actions_are_pinned_to_commit_shas(self):
        for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
            for line_number, line in enumerate(workflow.read_text().splitlines(), start=1):
                if "uses:" not in line:
                    continue
                reference = line.split("uses:", 1)[1].strip().split()[0]
                if reference.startswith("./"):
                    continue
                name, _, revision = reference.partition("@")
                self.assertRegex(
                    revision,
                    r"^[0-9a-f]{40}$",
                    f"{workflow.name}:{line_number} action {name} is not pinned to a commit SHA",
                )

    def test_workflows_and_dependabot_cover_supply_chain(self):
        codeql = (ROOT / ".github/workflows/codeql.yml").read_text()
        for token in (
            "github/codeql-action/init@",
            "github/codeql-action/analyze@",
            "language: rust",
            "language: javascript-typescript",
            "language: python",
            "security-events: write",
        ):
            self.assertIn(token, codeql)

        security = (ROOT / ".github/workflows/security.yml").read_text()
        for token in (
            "scripts/secret_scan.py",
            "scripts/secret_scan.py --history",
            "EmbarkStudios/cargo-deny-action@",
            "npm audit --audit-level=high",
            "contents: read",
        ):
            self.assertIn(token, security)

        compose = (ROOT / "compose.yaml").read_text()
        for token in (
            "driver: json-file",
            "max-size: \"${DMAIL_LOG_MAX_SIZE:-10m}\"",
            "max-file: \"${DMAIL_LOG_MAX_FILES:-5}\"",
            "DMAIL_LOG_FORMAT: \"${DMAIL_LOG_FORMAT:-json}\"",
            "no-new-privileges:true",
            "cap_drop:",
            "read_only: true",
        ):
            self.assertIn(token, compose)
        self.assertGreaterEqual(compose.count("driver: json-file"), 2)

        dependabot = (ROOT / ".github/dependabot.yml").read_text()
        for ecosystem in (
            "package-ecosystem: cargo",
            "package-ecosystem: github-actions",
            "package-ecosystem: npm",
            "package-ecosystem: docker",
        ):
            self.assertIn(ecosystem, dependabot)

        release = (ROOT / ".github/workflows/release.yml").read_text()
        for token in (
            "platform: linux/amd64",
            "platform: linux/arm64",
            "runner: ubuntu-latest",
            "runner: ubuntu-24.04-arm",
            "platforms: ${{ matrix.platform }}",
            "registry: ghcr.io",
            "sbom: true",
            "provenance: mode=max",
            "DMAIL_RELEASE_SIGNING_KEY",
            "scripts/release_manifest.py",
            "scripts/release_gate.py cadence",
            "scripts/release_gate.py checks",
            "aquasecurity/trivy-action@",
            "environment: release",
            "imagetools create",
        ):
            self.assertIn(token, release)

    def test_deploy_reverse_proxy_and_autoconfig_examples(self):
        nginx = (ROOT / "deploy/nginx/dmail.conf").read_text()
        for token in (
            "server_name mail.example.com;",
            "listen 443 ssl;",
            "http2 on;",
            "ssl_certificate /etc/letsencrypt/live/mail.example.com/fullchain.pem;",
            "client_max_body_size 32m;",
            "proxy_pass http://127.0.0.1:8080;",
            "proxy_set_header Host $host;",
            "proxy_buffering off;",
            "Security headers are emitted by Dmail itself",
        ):
            self.assertIn(token, nginx)

        caddy = (ROOT / "deploy/Caddyfile").read_text()
        for token in (
            "mail.example.com {",
            "request_body {",
            "max_size 32MB",
            "reverse_proxy 127.0.0.1:8080 {",
            "flush_interval -1",
            "-Server",
            "Dmail emits its own security headers",
        ):
            self.assertIn(token, caddy)

        deploy_doc = (ROOT / "deploy/README.md").read_text()
        for token in (
            "Dmail emits its global security headers",
            "config-v1.1.xml?emailaddress=",
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            "/autodiscover/autodiscover.xml",
            "DMAIL_MAIL_HOSTNAME",
            "certificate",
            "deploy-stalwart-cert.sh",
            "ReloadTlsCertificates",
            "certbot-deploy-hook.sh",
            "dmail-cert-deploy.timer",
        ):
            self.assertIn(token, deploy_doc)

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
