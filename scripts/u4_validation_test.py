#!/usr/bin/env python3
"""Tests for the repeatable U4 security/resilience validation helpers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "u4_validation.py"


def load_module():
	spec = importlib.util.spec_from_file_location("u4_validation", SCRIPT_PATH)
	assert spec and spec.loader
	module = importlib.util.module_from_spec(spec)
	sys.modules["u4_validation"] = module
	script_dir = str(pathlib.Path(__file__).resolve().parent)
	if script_dir not in sys.path:
		sys.path.insert(0, script_dir)
	spec.loader.exec_module(module)
	return module


u4 = load_module()


class U4ValidationHelperTests(unittest.TestCase):
	def test_extracts_and_validates_strict_meta_csp(self) -> None:
		html = '''<!doctype html><html><head>
			<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'sha256-abc123='; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'">
		</head></html>'''
		values = u4.extract_csp_meta(html)
		self.assertEqual(len(values), 1)
		ok, detail = u4.evaluate_csp_meta(values[0])
		self.assertTrue(ok, detail)
		bad_ok, bad_detail = u4.evaluate_csp_meta(
			"default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'"
		)
		self.assertFalse(bad_ok)
		self.assertIn("unsafe-inline", bad_detail)
		no_hash_ok, no_hash_detail = u4.evaluate_csp_meta(
			"default-src 'self'; script-src 'self'; object-src 'none'"
		)
		self.assertFalse(no_hash_ok)
		self.assertIn("sha256", no_hash_detail)

	def test_evaluates_security_headers(self) -> None:
		headers = dict(u4.EXPECTED_HEADERS)
		ok, detail = u4.evaluate_security_headers(headers)
		self.assertTrue(ok, detail)
		missing = dict(headers)
		missing.pop("strict-transport-security")
		ok, detail = u4.evaluate_security_headers(missing)
		self.assertFalse(ok)
		self.assertIn("strict-transport-security", detail)

	def test_extracts_docker_host_port_bindings(self) -> None:
		port_map = {
			"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18080"}],
			"995/tcp": [{"HostIp": "127.0.0.1", "HostPort": "19995"}],
			"25/tcp": [{"HostIp": "0.0.0.0", "HostPort": "2525"}],
			"4190/tcp": None,
		}
		self.assertEqual(
			u4.host_port_bindings(port_map, "8080/tcp"),
			[("127.0.0.1", "18080")],
		)
		self.assertEqual(u4.host_port_bindings(port_map, "25/tcp"), [("0.0.0.0", "2525")])
		self.assertEqual(u4.host_port_bindings(port_map, "4190/tcp"), [])
		self.assertEqual(u4.host_port_bindings(port_map, "9999/tcp"), [])

	def test_parses_csp_directives_ignoring_empty_segments(self) -> None:
		directives = u4.parse_csp_directives("default-src 'self';; script-src 'self' 'sha256-x='; img-src 'self' data:")
		self.assertEqual(directives["default-src"], ["'self'"])
		self.assertEqual(directives["script-src"], ["'self'", "'sha256-x='"])
		self.assertEqual(directives["img-src"], ["'self'", "data:"])

	def test_reverse_proxy_examples_do_not_duplicate_security_headers(self) -> None:
		root = pathlib.Path(__file__).resolve().parent.parent
		disallowed = (
			"Strict-Transport-Security",
			"X-Content-Type-Options",
			"Referrer-Policy",
			"X-Frame-Options",
			"Permissions-Policy",
			"frame-ancestors",
		)
		for relative in (
			"deploy/nginx/dmail.conf",
			"deploy/Caddyfile",
			"deploy/cloudpanel/nginx.conf",
		):
			content = (root / relative).read_text(encoding="utf-8")
			for item in disallowed:
				self.assertNotIn(item, content, f"{relative} duplicates Dmail header {item}")

	def test_missing_env_file_exits_with_usage_error(self) -> None:
		missing = pathlib.Path(tempfile.gettempdir()) / "dmail-u4-missing.env"
		if missing.exists():
			missing.unlink()
		with contextlib.redirect_stderr(io.StringIO()):
			self.assertEqual(u4.main(["--env-file", str(missing)]), 2)


if __name__ == "__main__":
	unittest.main()
