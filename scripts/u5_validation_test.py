#!/usr/bin/env python3
"""Tests for the repeatable U5 backup/restore/update validation helpers."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import pathlib
import ssl
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "u5_validation.py"


def load_module():
	spec = importlib.util.spec_from_file_location("u5_validation", SCRIPT_PATH)
	assert spec and spec.loader
	module = importlib.util.module_from_spec(spec)
	sys.modules["u5_validation"] = module
	script_dir = str(pathlib.Path(__file__).resolve().parent)
	if script_dir not in sys.path:
		sys.path.insert(0, script_dir)
	spec.loader.exec_module(module)
	return module


u5 = load_module()


class U5ValidationHelperTests(unittest.TestCase):
	def test_extracts_named_volume_from_docker_inspect(self) -> None:
		inspect_data = {
			"Mounts": [
				{"Type": "volume", "Name": "project_stalwart-data", "Destination": "/var/lib/stalwart"},
				{"Type": "volume", "Name": "project_dmail-data", "Destination": "/data"},
				{"Type": "bind", "Source": "/tmp/socket", "Destination": "/run/dmail-updater"},
			]
		}
		self.assertEqual(u5.extract_mount_name(inspect_data, "/data"), "project_dmail-data")
		self.assertEqual(u5.extract_mount_name(inspect_data, "/var/lib/stalwart"), "project_stalwart-data")
		self.assertIsNone(u5.extract_mount_name(inspect_data, "/missing"))
		self.assertIsNone(u5.extract_mount_name({}, "/data"))

	def test_certificate_fingerprint_matches_openssl_der(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			cert, _key = u5.generate_certificate(pathlib.Path(directory), "test", "mail.example.test")
			pem = cert.read_text(encoding="utf-8")
			der = ssl.PEM_cert_to_DER_cert(pem)
			self.assertEqual(u5.cert_der_fingerprint(pem), hashlib.sha256(der).hexdigest())
			self.assertIn("BEGIN CERTIFICATE", pem)

	def test_parses_updater_socket_json_responses(self) -> None:
		payload = u5.parse_updater_response('{"ok": true, "service": "dmail-updater", "version": "1.2.3"}')
		self.assertEqual(payload["service"], "dmail-updater")
		with self.assertRaises(u5.ValidationError):
			u5.parse_updater_response("not json")
		with self.assertRaises(u5.ValidationError):
			u5.parse_updater_response("[1, 2, 3]")

	def test_missing_env_file_exits_with_usage_error(self) -> None:
		missing = pathlib.Path(tempfile.gettempdir()) / "dmail-u5-missing.env"
		if missing.exists():
			missing.unlink()
		with contextlib.redirect_stderr(io.StringIO()):
			self.assertEqual(u5.main(["--env-file", str(missing)]), 2)


if __name__ == "__main__":
	unittest.main()
