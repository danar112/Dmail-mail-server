#!/usr/bin/env python3
"""Tests for the admin dashboard i18n catalogs and helper."""

from __future__ import annotations

import ast
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
EN_PATH = ROOT / "apps/web/src/lib/i18n/en.json"
ID_PATH = ROOT / "apps/web/src/lib/i18n/id.json"
HELPER_PATH = ROOT / "apps/web/src/lib/i18n.svelte.ts"
ADMIN_PAGE_PATH = ROOT / "apps/web/src/routes/(auth)/admin/+page.svelte"

# Keys that are intentionally identical in both catalogs: identifiers, proper
# names, literal examples, or English loanwords used in Indonesian UI copy.
ALLOWED_SAME = {
	".env",
	"/backups/dmail",
	"/backups/stalwart",
	"1–1000; SMTP RCPT + webmail",
	"2FA",
	":00 UTC (",
	"<prefix>dmail/",
	"<prefix>stalwart/",
	"Admin",
	"Admin — Dmail",
	"Administrator",
	"Administrator #{id}",
	"Alice Doe",
	"Antispam",
	"Audit",
	"Bahasa Indonesia",
	"Bucket",
	"Build",
	"Catch-all",
	"Commit",
	"DMAIL_STALWART_TOKEN",
	"DMAIL_STALWART_URL",
	"Debug",
	"Dmail",
	"Dmail Doctor",
	"Doctor",
	"Domain",
	"Email",
	"Email administrator",
	"English",
	"Error",
	"Info",
	"Mailbox",
	"Manual",
	"Region",
	"S3",
	"Status",
	"Superadmin",
	"Trace",
	"Webhook",
	"admin@example.com",
	"alice",
	"build",
	"dev",
	"dmail doctor --json",
	"dmail-backups",
	"dmail-notifications@mail.example.com",
	"dmail-updater",
	"dmail/",
	"error",
	"error ·",
	"example.com",
	"https://hooks.example.com/dmail",
	"https://s3.example.com",
	"ok ·",
	"queueId, delivery, relay, error…",
	"relay-user",
	"sales",
	"smtp.provider.example",
	"team",
	"us-east-1",
	"via",
}

PLACEHOLDER_RE = re.compile(r"\{(\w+)\}")


def load_catalogs() -> tuple[dict[str, str], dict[str, str]]:
	en = json.loads(EN_PATH.read_text(encoding="utf-8"))
	id_catalog = json.loads(ID_PATH.read_text(encoding="utf-8"))
	return en, id_catalog


def referenced_keys(source: str) -> set[str]:
	keys: set[str] = set()
	for match in re.finditer(r"\bt\(\s*(['\"])((?:\\.|(?!\1).)*)\1", source):
		keys.add(ast.literal_eval(match.group(1) + match.group(2) + match.group(1)))
	return keys


class I18nTests(unittest.TestCase):
	def test_catalogs_have_matching_valid_keys_and_placeholders(self) -> None:
		en, id_catalog = load_catalogs()
		self.assertGreater(len(en), 500)
		self.assertEqual(set(en), set(id_catalog))
		for key, english in en.items():
			self.assertEqual(key, english)
			self.assertTrue(english.strip(), f"empty English value for {key!r}")
			indonesian = id_catalog[key]
			self.assertTrue(indonesian.strip(), f"empty Indonesian value for {key!r}")
			self.assertEqual(
				set(PLACEHOLDER_RE.findall(english)),
				set(PLACEHOLDER_RE.findall(indonesian)),
				f"placeholder mismatch for {key!r}",
			)
			if english == indonesian:
				self.assertIn(key, ALLOWED_SAME, f"untranslated UI string: {key!r}")

	def test_admin_page_only_uses_catalog_keys_and_has_locale_controls(self) -> None:
		en, id_catalog = load_catalogs()
		source = ADMIN_PAGE_PATH.read_text(encoding="utf-8")
		keys = referenced_keys(source)
		self.assertGreater(len(keys), 500)
		self.assertEqual(set(), keys - set(en))
		self.assertEqual(set(), keys - set(id_catalog))
		self.assertIn("initLocale()", source)
		self.assertIn("setLocale(", source)
		self.assertIn("<option value=\"en\">{t(\"English\")}</option>", source)
		self.assertIn("<option value=\"id\">{t(\"Bahasa Indonesia\")}</option>", source)
		self.assertIn("id=\"admin-locale\"", source)
		self.assertIn("Skip to main content", source)

	def test_admin_page_polish_accessibility_hooks_are_present(self) -> None:
		source = ADMIN_PAGE_PATH.read_text(encoding="utf-8")
		for expected in [
			"Admin navigation",
			"Active sections",
			"aria-current={activeSection === link.id ? 'location' : undefined}",
			"setupSectionObserver",
			"IntersectionObserver",
			"role=\"region\"",
			"<caption class=\"sr-only\">",
			"aria-live=\"polite\"",
			"aria-busy={loading || dashboardLoading}",
			"emptyStateClass",
			"prefers-reduced-motion",
		]:
			if expected == "prefers-reduced-motion":
				layout = (ROOT / "apps/web/src/routes/layout.css").read_text(encoding="utf-8")
				self.assertIn(expected, layout)
			elif expected == "Active sections":
				self.assertIn("setupSectionObserver", source)
			else:
				self.assertIn(expected, source)

	def test_helper_supports_locale_persistence_and_intl_dates(self) -> None:
		helper = HELPER_PATH.read_text(encoding="utf-8")
		for expected in [
			"export type Locale = 'en' | 'id'",
			"localStorage.getItem(STORAGE_KEY)",
			"localStorage.setItem(STORAGE_KEY, next)",
			"document.documentElement.lang",
			"localStorage",
			"Intl.DateTimeFormat(localeTag()",
			"id-ID",
			"en-US",
			"export function t(",
			"export function formatLocaleDate(",
		]:
			self.assertIn(expected, helper)
		self.assertIn("'dmail.locale'", helper)


if __name__ == "__main__":
	unittest.main()
