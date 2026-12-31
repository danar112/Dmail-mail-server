#!/usr/bin/env python3
"""Regression tests for the CloudPanel U1 findings follow-up in docs/tutorial."""

from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
TUTORIAL = ROOT / "docs/cloudpanel-tutorial.md"
INSTALL = ROOT / "docs/INSTALL.md"
README = ROOT / "README.md"
RUNBOOK = ROOT / "deploy/cloudpanel/README.md"
CARGO_TOML = ROOT / "Cargo.toml"


class U1FindingsTests(unittest.TestCase):
	def test_tutorial_uses_generic_placeholders_without_private_addresses(self) -> None:
		text = TUTORIAL.read_text(encoding="utf-8")
		for placeholder in (
			"<mail-host>",
			"<domain>",
			"<IPv4>",
			"<IPv6>",
			"<admin-email>",
			"<site-user>",
			"<strong-password>",
			"<free-dmail-port>",
			"<free-stalwart-port>",
		):
			self.assertIn(placeholder, text)
		self.assertNotIn("example.com", text)
		ipv4s = re.findall(r"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])", text)
		self.assertTrue(ipv4s)
		self.assertEqual({address for address in ipv4s if address not in {"127.0.0.1", "0.0.0.0"}}, set())
		self.assertIsNone(re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text))

	def test_tutorial_covers_u1_findings_and_expected_checks(self) -> None:
		text = TUTORIAL.read_text(encoding="utf-8")
		for token in (
			"postqueue -p",
			"systemctl disable --now postfix",
			"sendmail",
			"18080+",
			"DMAIL_MAIL_HOSTNAME",
			"client_max_body_size 32m;",
			'proxy_set_header Connection "";',
			"proxy_buffering off;",
			"proxy_cache off;",
			"clpctl site:add:reverse-proxy",
			"clpctl lets-encrypt:install:certificate",
			"deploy-stalwart-cert.sh",
			"resolvectl flush-caches",
			"restart dmail",
			"ufw allow 80/tcp",
			"ufw allow 443/tcp",
			"DOCKER-USER",
			"995,4190",
			"v=spf1 mx -all",
			"v=DMARC1; p=none; rua=mailto:<admin-email>",
			"DKIM",
			"PTR",
			"DNS-only",
			"dmail doctor",
			"clpctl site:delete --domainName=<mail-host>",
			"Expected:",
			"Troubleshooting",
		):
			self.assertIn(token, text, token)

	def test_install_and_runbook_are_synchronized_with_u1_findings(self) -> None:
		install = INSTALL.read_text(encoding="utf-8")
		for token in (
			"cloudpanel-tutorial.md",
			"cloudpanel/README.md",
			"postqueue -p",
			"sendmail",
			"ufw allow 80/tcp",
			"ufw allow 443/tcp",
			"DOCKER-USER",
			"995,4190",
			"resolvectl flush-caches",
			"compose.yaml restart dmail",
			"clpctl site:delete",
			"defaultHostname",
			"client_max_body_size 32m;",
			"proxy_buffering off",
			"proxy_cache off",
			"18080+",
			"PTR",
		):
			self.assertIn(token, install, token)
		runbook = RUNBOOK.read_text(encoding="utf-8")
		self.assertIn("../../docs/cloudpanel-tutorial.md", runbook)
		self.assertIn("automatic loopback port selection", runbook)
		readme = README.read_text(encoding="utf-8")
		self.assertIn("docs/cloudpanel-tutorial.md", readme)

	def test_docs_version_banners_match_workspace_version(self) -> None:
		cargo = CARGO_TOML.read_text(encoding="utf-8")
		match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo)
		self.assertIsNotNone(match)
		version = match.group(1)
		install = INSTALL.read_text(encoding="utf-8")
		readme = README.read_text(encoding="utf-8")
		threat = (ROOT / "docs/threat-model.md").read_text(encoding="utf-8")
		updates = (ROOT / "docs/updates.md").read_text(encoding="utf-8")
		self.assertIn(f"current pre-release is `{version}`", install)
		self.assertIn(f"current pre-release, **`{version}`**", readme)
		self.assertIn(f"| `{version}` |", readme)
		self.assertIn(version, threat)
		self.assertIn(f"`{version}`", updates)


if __name__ == "__main__":
	unittest.main()
