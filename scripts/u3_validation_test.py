#!/usr/bin/env python3
"""Tests for the repeatable U3 local mail-flow validation helpers."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from email.header import Header

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "u3_validation.py"


def load_module():
	spec = importlib.util.spec_from_file_location("u3_validation", SCRIPT_PATH)
	assert spec and spec.loader
	module = importlib.util.module_from_spec(spec)
	sys.modules["u3_validation"] = module
	script_dir = str(pathlib.Path(__file__).resolve().parent)
	if script_dir not in sys.path:
		sys.path.insert(0, script_dir)
	spec.loader.exec_module(module)
	return module


u3 = load_module()


class U3ValidationHelperTests(unittest.TestCase):
	def test_parses_plain_message_and_dkim_header(self) -> None:
		message = u3.build_plain_message(
			"u3-bob@example.test",
			"u3-alice@example.test",
			"U3 SMTP marker",
			"Hello from local SMTP",
		)
		message["DKIM-Signature"] = "v=1; a=rsa-sha256; d=example.test; s=test; bh=x; b=y"
		parsed = u3.parse_rfc822_message(message.as_bytes())
		self.assertEqual(parsed["subject"], "U3 SMTP marker")
		self.assertEqual(parsed["from"], ["u3-bob@example.test"])
		self.assertEqual(parsed["to"], ["u3-alice@example.test"])
		self.assertIn("Hello from local SMTP", str(parsed["body"]))
		self.assertTrue(parsed["dkim_signature"])

	def test_parses_multipart_encoded_subject_and_address_list_helper(self) -> None:
		message = u3.build_plain_message(
			"Bob <u3-bob@example.test>", "Alice <u3-alice@example.test>", "placeholder", "plain text"
		)
		message.replace_header("Subject", Header("U3 webmail lokal", "utf-8").encode())
		message.add_alternative("<p>html text</p>", subtype="html")
		parsed = u3.parse_rfc822_message(message.as_bytes())
		self.assertEqual(parsed["subject"], "U3 webmail lokal")
		self.assertEqual(parsed["from"], ["u3-bob@example.test"])
		self.assertEqual(parsed["to"], ["u3-alice@example.test"])
		self.assertIn("plain text", str(parsed["body"]))
		self.assertFalse(parsed["dkim_signature"])
		self.assertTrue(
			u3.address_list_contains(
				[{"name": "Alice", "email": "U3-Alice@Example.Test"}], "u3-alice@example.test"
			)
		)
		self.assertFalse(u3.address_list_contains([{"email": "other@example.test"}], "u3-alice@example.test"))
		self.assertFalse(u3.address_list_contains(None, "u3-alice@example.test"))

	def test_parse_empty_message_is_safe(self) -> None:
		parsed = u3.parse_rfc822_message(b"Subject: Empty\r\n\r\n")
		self.assertEqual(parsed["subject"], "Empty")
		self.assertEqual(parsed["from"], [])
		self.assertEqual(parsed["to"], [])
		self.assertEqual(parsed["body"], "")

	def test_missing_env_file_exits_with_usage_error(self) -> None:
		missing = pathlib.Path(tempfile.gettempdir()) / "dmail-u3-missing.env"
		if missing.exists():
			missing.unlink()
		with contextlib.redirect_stderr(io.StringIO()):
			self.assertEqual(u3.main(["--env-file", str(missing)]), 2)


if __name__ == "__main__":
	unittest.main()
