#!/usr/bin/env python3
"""Tests for the repeatable U2 local validation script helpers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "u2_validation.py"


def load_module():
	spec = importlib.util.spec_from_file_location("u2_validation", SCRIPT_PATH)
	assert spec and spec.loader
	module = importlib.util.module_from_spec(spec)
	sys.modules["u2_validation"] = module
	spec.loader.exec_module(module)
	return module


u2 = load_module()


def sample_zone(domain: str, mail_host: str, selectors: list[str]) -> str:
	lines = [
		f"{domain}. IN MX 10 {mail_host}.",
		f'{domain}. IN TXT "v=spf1 mx -all"',
		f'_dmarc.{domain}. IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@{domain}"',
		f"autoconfig.{domain}. IN CNAME {mail_host}.",
		f"autodiscover.{domain}. IN CNAME {mail_host}.",
	]
	for selector in selectors:
		lines.append(
			f'{selector}._domainkey.{domain}. IN TXT "v=DKIM1; k=ed25519; p=test"'
		)
	for service, port in u2.EXPECTED_SRV:
		lines.append(f"{service}.{domain}. IN SRV 0 1 {port} {mail_host}.")
	return "\n".join(lines)


class U2ValidationHelperTests(unittest.TestCase):
	def test_parse_env_file_and_totp_rfc_vectors(self) -> None:
		with tempfile.TemporaryDirectory() as tmp:
			path = pathlib.Path(tmp) / "test.env"
			path.write_text(
				"# comment\nDMAIL_HTTP_PORT=18080\nDMAIL_SETUP_TOKEN='example token value'\nEMPTY=\n",
				encoding="utf-8",
			)
			env = u2.parse_env_file(path)
		self.assertEqual(env["DMAIL_HTTP_PORT"], "18080")
		self.assertEqual(env["DMAIL_SETUP_TOKEN"], "example token value")
		self.assertEqual(env["EMPTY"], "")

		# RFC 6238 test secret for SHA-1 is ASCII "12345678901234567890".
		secret = b"12345678901234567890"
		base32_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
		self.assertEqual(u2.decode_base32(base32_secret.lower()), secret)
		self.assertEqual(u2.totp_at(secret, 59), "287082")
		self.assertEqual(u2.totp_at(secret, 1111111109), "081804")
		self.assertEqual(u2.totp_at(secret, 1234567890), "005924")

	def test_zone_parser_and_validator_accept_complete_zone(self) -> None:
		domain = "u2.example.test"
		selectors = ["dmail-ed25519-test", "dmail-rsa-test"]
		zone = sample_zone(domain, "mail.example.test", selectors)
		records = u2.parse_zone_records(zone)
		self.assertTrue(any(rtype == "MX" for _, rtype, _ in records))
		results = u2.validate_zone_records(zone, domain, "mail.example.test", selectors)
		self.assertTrue(all(ok for _, ok, _ in results), results)
		names = {name for name, _, _ in results}
		self.assertIn("dns.mx", names)
		self.assertIn("dns.spf", names)
		self.assertIn("dns.dmarc", names)
		self.assertIn("dns.dkim", names)
		self.assertIn("dns.autoconfig", names)
		self.assertIn("dns.autodiscover", names)
		self.assertIn("dns.srv", names)

	def test_zone_validator_reports_missing_dkim_srv_and_wrong_mx(self) -> None:
		domain = "u2.example.test"
		zone = "\n".join(
			[
				f"{domain}. IN MX 10 wrong.example.test.",
				f'{domain}. IN TXT "v=spf1 mx -all"',
			]
		)
		results = {
			name: (ok, detail)
			for name, ok, detail in u2.validate_zone_records(
				zone, domain, "mail.example.test", ["selector-one"]
			)
		}
		self.assertFalse(results["dns.mx"][0])
		self.assertTrue(results["dns.spf"][0])
		self.assertFalse(results["dns.dmarc"][0])
		self.assertFalse(results["dns.dkim"][0])
		self.assertIn("selector-one", results["dns.dkim"][1])
		self.assertFalse(results["dns.autoconfig"][0])
		self.assertFalse(results["dns.autodiscover"][0])
		self.assertFalse(results["dns.srv"][0])
		self.assertIn("_imaps._tcp", results["dns.srv"][1])

	def test_missing_env_file_exits_with_usage_error(self) -> None:
		missing = pathlib.Path(tempfile.gettempdir()) / "dmail-u2-missing.env"
		if missing.exists():
			missing.unlink()
		with contextlib.redirect_stderr(io.StringIO()):
			self.assertEqual(u2.main(["--env-file", str(missing)]), 2)


if __name__ == "__main__":
	unittest.main()
