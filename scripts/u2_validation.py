#!/usr/bin/env python3
"""Repeatable U2 local validation for Dmail + Stalwart.

Runs against a *fresh* local Compose stack started by ``scripts/setup.sh``:
superadmin setup + TOTP enrollment, domain creation, DKIM rotation, DNS zone
record validation, mailbox + alias creation, webmail session login/logout,
IMAP and SMTP submission login, and audit trail checks.

The script reads configuration from a Dmail env file (``DMAIL_SETUP_TOKEN``,
ports, hostname, primary domain). Generated passwords, TOTP secrets, cookies,
and recovery codes are kept in memory only and never printed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import imaplib
import json
import pathlib
import re
import secrets
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_DOMAIN_PREFIX = "u2"
# Secure client SRV records emitted by Stalwart's generated DNS zone for a
# domain. StartTLS/autodiscover SRV names are documented separately for
# public DNS because Stalwart provides implicit-TLS/JMAP records by default.
EXPECTED_SRV = [
    ("_imaps._tcp", 993),
    ("_submissions._tcp", 465),
    ("_jmap._tcp", 443),
    ("_pop3s._tcp", 995),
]


class ValidationError(RuntimeError):
    """A U2 validation step failed with a user-readable but secret-free message."""


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def parse_env_file(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def decode_base32(encoded: str) -> bytes:
    normalized = "".join(
        character for character in encoded if not character.isspace() and character != "-"
    ).upper()
    padding = (-len(normalized)) % 8
    return base64.b32decode(normalized + "=" * padding)


def totp_at(secret: bytes, unix_time: int, period: int = 30, digits: int = 6) -> str:
    counter = unix_time // period
    digest = hmac.new(secret, counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[19] & 0x0F
    binary = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def parse_zone_records(zone: str) -> list[tuple[str, str, str]]:
    """Parse simple zone-file lines into (owner, type, data) tuples."""
    records: list[tuple[str, str, str]] = []
    for raw_line in zone.splitlines():
        line = raw_line.split(";", 1)[0].strip()
        if not line or " IN " not in f" {line} ":
            continue
        tokens = line.split()
        try:
            in_index = next(i for i, token in enumerate(tokens) if token.upper() == "IN")
        except StopIteration:
            continue
        if in_index == 0 or in_index + 1 >= len(tokens):
            continue
        owner = tokens[in_index - 1].rstrip(".").lower()
        rrtype = tokens[in_index + 1].upper()
        data = " ".join(tokens[in_index + 2 :])
        records.append((owner, rrtype, data))
    return records


def normalize_host(value: str) -> str:
    return value.strip().rstrip(".").lower()


def target_matches(data: str, expected_host: str) -> bool:
    expected = normalize_host(expected_host)
    return any(normalize_host(token) == expected for token in data.split())


def validate_zone_records(
    zone: str, domain: str, mail_host: str, dkim_selectors: list[str]
) -> list[tuple[str, bool, str]]:
    domain = normalize_host(domain)
    mail_host = normalize_host(mail_host)
    records = parse_zone_records(zone)
    results: list[tuple[str, bool, str]] = []

    mx = [data for owner, rrtype, data in records if owner == domain and rrtype == "MX"]
    results.append(
        (
            "dns.mx",
            any(target_matches(data, mail_host) for data in mx),
            f"{domain} MX -> {mail_host}" if mx else "MX record missing from DNS zone",
        )
    )

    txt_apex = [
        data for owner, rrtype, data in records if owner == domain and rrtype == "TXT"
    ]
    results.append(
        (
            "dns.spf",
            any("v=spf1" in data.lower() for data in txt_apex),
            "SPF TXT record present at domain apex"
            if txt_apex
            else "SPF TXT record missing at domain apex",
        )
    )

    dmarc = [
        data
        for owner, rrtype, data in records
        if owner == f"_dmarc.{domain}" and rrtype == "TXT"
    ]
    results.append(
        (
            "dns.dmarc",
            any("v=dmarc1" in data.lower() for data in dmarc),
            f"_dmarc.{domain} TXT record present"
            if dmarc
            else f"_dmarc.{domain} TXT record missing",
        )
    )

    missing_selectors: list[str] = []
    for selector in dkim_selectors:
        owner = f"{normalize_host(selector)}._domainkey.{domain}"
        entries = [
            data
            for record_owner, rrtype, data in records
            if record_owner == owner and rrtype == "TXT"
        ]
        if not any("v=dkim1" in data.lower() for data in entries):
            missing_selectors.append(selector)
    results.append(
        (
            "dns.dkim",
            bool(dkim_selectors) and not missing_selectors,
            (
                f"DKIM TXT records present for {len(dkim_selectors)} selector(s)"
                if dkim_selectors and not missing_selectors
                else f"DKIM TXT record missing for selector(s): {', '.join(missing_selectors) or '(none found)'}"
            ),
        )
    )

    for service in ("autoconfig", "autodiscover"):
        owner = f"{service}.{domain}"
        cnames = [
            data
            for record_owner, rrtype, data in records
            if record_owner == owner and rrtype == "CNAME"
        ]
        results.append(
            (
                f"dns.{service}",
                any(target_matches(data, mail_host) for data in cnames),
                f"{owner} CNAME -> {mail_host}"
                if any(target_matches(data, mail_host) for data in cnames)
                else f"{owner} CNAME to {mail_host} missing",
            )
        )

    missing_srv: list[str] = []
    for service, port in EXPECTED_SRV:
        owner = f"{service}.{domain}"
        entries = [
            data
            for record_owner, rrtype, data in records
            if record_owner == owner and rrtype == "SRV"
        ]
        if not any(
            str(port) in data.split() and target_matches(data, mail_host)
            for data in entries
        ):
            missing_srv.append(f"{owner}:{port}")
    results.append(
        (
            "dns.srv",
            not missing_srv,
            (
                f"{len(EXPECTED_SRV)} SRV records present"
                if not missing_srv
                else f"SRV record(s) missing: {', '.join(missing_srv)}"
            ),
        )
    )
    return results


class ApiClient:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def cookie(self, name: str) -> str:
        for item in self.jar:
            if item.name == name:
                return item.value
        return ""

    def request(
        self,
        method: str,
        path: str,
        body: object | None = None,
        *,
        csrf_cookie: str | None = None,
        headers: dict[str, str] | None = None,
        expected: set[int] | None = None,
    ) -> tuple[int, object | None]:
        url = self.base_url + path
        request_headers = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if csrf_cookie:
            token = self.cookie(csrf_cookie)
            if not token:
                raise ValidationError(f"CSRF cookie {csrf_cookie} is missing")
            request_headers["X-CSRF-Token"] = token
        request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                status = response.status
                raw = response.read()
        except urllib.error.HTTPError as error:
            status = error.code
            raw = error.read()
            error.close()
        parsed: object | None = None
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
        if expected is not None and status not in expected:
            detail = ""
            if isinstance(parsed, dict):
                code = parsed.get("code")
                message = parsed.get("error") or parsed.get("message") or parsed.get("detail")
                detail = f" ({code}: {message})" if code or message else ""
            raise ValidationError(f"{method} {path} returned HTTP {status}{detail}")
        return status, parsed


def require_dict(value: object | None, label: str) -> dict:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} did not return a JSON object")
    return value


def run_validation(
    *,
    base_url: str,
    env: dict[str, str],
    domain: str,
    mail_host: str,
    imap_host: str,
    imap_port: int,
    smtp_host: str,
    smtp_port: int,
    allow_non_loopback: bool = False,
) -> list[Check]:
    parsed_url = urllib.parse.urlparse(base_url)
    if not parsed_url.scheme.startswith("http") or not parsed_url.hostname:
        raise ValidationError("--base-url must be an http:// or https:// URL")
    if parsed_url.hostname not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise ValidationError(
            "refusing to initialize a non-loopback host; pass --allow-non-loopback explicitly if intentional"
        )
    setup_token = env.get("DMAIL_SETUP_TOKEN", "")
    if not setup_token:
        raise ValidationError("DMAIL_SETUP_TOKEN is required in the env file")

    checks: list[Check] = []
    admin = ApiClient(base_url)

    _, health = admin.request("GET", "/healthz", expected={200})
    health_obj = require_dict(health, "healthz")
    if health_obj.get("status") != "ok":
        raise ValidationError("healthz did not report status ok")
    checks.append(Check("healthz", True, f"service {health_obj.get('service')} version {health_obj.get('version')}"))

    _, setup_status = admin.request("GET", "/api/v1/setup/status", expected={200})
    setup_obj = require_dict(setup_status, "setup status")
    if not setup_obj.get("setup_required") or not setup_obj.get("setup_available"):
        raise ValidationError(
            "setup is not required/available; U2 validation must run against a fresh local stack"
        )
    checks.append(Check("setup_status", True, "fresh setup required and setup token available"))

    admin_email = f"u2-admin@{normalize_host(domain)}"
    admin_password = secrets.token_urlsafe(24)
    _, setup = admin.request(
        "POST",
        "/api/v1/setup",
        {"name": "U2 Validation Admin", "email": admin_email, "password": admin_password},
        headers={"X-Dmail-Setup-Token": setup_token},
        expected={201},
    )
    setup_obj = require_dict(setup, "setup response")
    setup_admin = require_dict(setup_obj.get("admin"), "setup admin")
    if setup_admin.get("role") != "superadmin" or setup_admin.get("email") != admin_email:
        raise ValidationError("setup did not create the expected superadmin")
    checks.append(Check("superadmin_setup", True, "superadmin created with one-time setup token"))

    _, login = admin.request(
        "POST",
        "/api/v1/auth/login",
        {"email": admin_email, "password": admin_password},
        expected={200},
    )
    login_obj = require_dict(login, "admin login")
    if login_obj.get("next") != "totp_setup":
        raise ValidationError("admin login did not request TOTP enrollment")
    checks.append(Check("admin_login", True, "password accepted; TOTP enrollment requested"))

    _, totp_setup = admin.request(
        "POST", "/api/v1/auth/totp/setup", csrf_cookie="dmail_csrf", expected={200}
    )
    totp_obj = require_dict(totp_setup, "TOTP setup")
    secret_value = totp_obj.get("secret")
    if not isinstance(secret_value, str) or not secret_value:
        raise ValidationError("TOTP setup did not return a secret")
    secret = decode_base32(secret_value)
    _, totp_enable = admin.request(
        "POST",
        "/api/v1/auth/totp/enable",
        {"code": totp_at(secret, int(time.time()))},
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    totp_enable_obj = require_dict(totp_enable, "TOTP enable")
    recovery_codes = totp_enable_obj.get("recovery_codes")
    if not isinstance(recovery_codes, list) or len(recovery_codes) < 8:
        raise ValidationError("TOTP enable did not return recovery codes")
    checks.append(Check("totp_enrollment", True, f"TOTP enabled with {len(recovery_codes)} recovery codes"))

    _, session = admin.request("GET", "/api/v1/auth/session", expected={200})
    session_obj = require_dict(session, "admin session")
    if not session_obj.get("authenticated") or not session_obj.get("verified"):
        raise ValidationError("admin session is not authenticated/verified after TOTP enrollment")
    checks.append(Check("admin_session_verified", True, "verified superadmin session active"))

    _, created_domain = admin.request(
        "POST",
        "/api/v1/admin/domains",
        {"name": domain},
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    domain_obj = require_dict(created_domain, "domain create")
    domain_id = domain_obj.get("id")
    if not isinstance(domain_id, str) or not domain_id:
        raise ValidationError("domain creation did not return an id")
    if normalize_host(str(domain_obj.get("name", ""))) != normalize_host(domain):
        raise ValidationError("created domain name does not match request")
    checks.append(Check("domain_create", True, f"{domain} created in Stalwart (id {domain_id})"))

    _, rotated = admin.request(
        "POST",
        f"/api/v1/admin/domains/{urllib.parse.quote(domain_id)}/dkim/rotate",
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    rotated_obj = require_dict(rotated, "DKIM rotation")
    if "PRIVATE KEY" in json.dumps(rotated_obj) or "privateKey" in rotated_obj:
        raise ValidationError("DKIM rotation response exposed private key material")
    new_keys = rotated_obj.get("new_keys")
    if not isinstance(new_keys, list) or not new_keys:
        raise ValidationError("DKIM rotation did not create active keys")
    key_types = sorted(str(key.get("key_type", "")) for key in new_keys if isinstance(key, dict))
    selectors = [
        str(key.get("selector", ""))
        for key in new_keys
        if isinstance(key, dict) and key.get("selector")
    ]
    if not selectors or not all(
        "Ed25519" in item or "Rsa" in item for item in key_types
    ):
        raise ValidationError("DKIM rotation did not create valid Ed25519/RSA key(s)")
    checks.append(
        Check(
            "dkim_rotate",
            True,
            f"DKIM rotated; new active selector(s): {', '.join(sorted(selectors))}",
        )
    )

    _, domains_response = admin.request("GET", "/api/v1/admin/domains", expected={200})
    domains_obj = require_dict(domains_response, "domain list")
    items = domains_obj.get("items")
    if not isinstance(items, list):
        raise ValidationError("domain list has no items array")
    listed_domain = next(
        (item for item in items if isinstance(item, dict) and item.get("id") == domain_id), None
    )
    if listed_domain is None:
        raise ValidationError("created domain was not returned by the domain list")
    zone = listed_domain.get("dns_zone_file")
    if not isinstance(zone, str) or not zone.strip():
        raise ValidationError("domain has no DNS zone file for record validation")
    checks.append(Check("dns_zone_present", True, f"DNS zone has {len(zone.splitlines())} line(s)"))

    zone_results = validate_zone_records(zone, domain, mail_host, selectors)
    for name, ok, detail in zone_results:
        checks.append(Check(name, ok, detail))
    zone_failures = [detail for _, ok, detail in zone_results if not ok]
    if zone_failures:
        raise ValidationError("DNS zone validation failed: " + "; ".join(zone_failures))

    mailbox_name = "u2-user"
    mailbox_password = secrets.token_urlsafe(24)
    _, created_mailbox = admin.request(
        "POST",
        "/api/v1/admin/mailboxes",
        {
            "name": mailbox_name,
            "domain_id": domain_id,
            "password": mailbox_password,
            "description": "U2 validation mailbox",
            "quota_mb": 512,
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    mailbox_obj = require_dict(created_mailbox, "mailbox create")
    mailbox_id = mailbox_obj.get("id")
    mailbox_email = str(mailbox_obj.get("email", ""))
    if not isinstance(mailbox_id, str) or mailbox_email != f"{mailbox_name}@{domain}":
        raise ValidationError("mailbox creation returned an unexpected id or email")
    checks.append(Check("mailbox_create", True, f"{mailbox_email} created with 512 MB quota"))

    alias_name = "u2-alias"
    _, alias_mailbox = admin.request(
        "POST",
        f"/api/v1/admin/mailboxes/{urllib.parse.quote(mailbox_id)}/aliases",
        {
            "name": alias_name,
            "domain_id": domain_id,
            "description": "U2 validation alias",
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    alias_obj = require_dict(alias_mailbox, "alias create")
    aliases = alias_obj.get("aliases")
    if not isinstance(aliases, list) or not any(
        isinstance(alias, dict) and alias.get("name") == alias_name for alias in aliases
    ):
        raise ValidationError("alias creation did not return the new alias")
    checks.append(Check("alias_create", True, f"{alias_name}@{domain} -> {mailbox_email}"))

    _, mailbox_list = admin.request("GET", "/api/v1/admin/mailboxes", expected={200})
    mailbox_list_obj = require_dict(mailbox_list, "mailbox list")
    listed_items = mailbox_list_obj.get("items")
    if not isinstance(listed_items, list):
        raise ValidationError("mailbox list has no items array")
    listed_mailbox = next(
        (item for item in listed_items if isinstance(item, dict) and item.get("id") == mailbox_id),
        None,
    )
    if listed_mailbox is None or not any(
        isinstance(alias, dict) and alias.get("name") == alias_name
        for alias in listed_mailbox.get("aliases", [])
    ):
        raise ValidationError("mailbox list did not show the mailbox and alias")
    checks.append(Check("mailbox_alias_listing", True, "mailbox and alias persisted in Stalwart listing"))

    mail = ApiClient(base_url)
    _, mail_login = mail.request(
        "POST",
        "/api/v1/mail/auth/login",
        {"email": mailbox_email, "password": mailbox_password},
        expected={200},
    )
    mail_login_obj = require_dict(mail_login, "mail login")
    if mail_login_obj.get("next") is not None:
        raise ValidationError("webmail login unexpectedly requires TOTP")
    checks.append(Check("webmail_login", True, "webmail password login accepted"))

    _, mail_session = mail.request("GET", "/api/v1/mail/auth/session", expected={200})
    mail_session_obj = require_dict(mail_session, "mail session")
    user = mail_session_obj.get("user")
    if (
        not mail_session_obj.get("authenticated")
        or not mail_session_obj.get("verified")
        or not isinstance(user, dict)
        or user.get("email") != mailbox_email
    ):
        raise ValidationError("webmail session is not verified for the test mailbox")
    checks.append(Check("webmail_session", True, "verified webmail session for test mailbox"))

    _, account = mail.request("GET", "/api/v1/mail/account", expected={200})
    account_obj = require_dict(account, "mail account")
    if account_obj.get("email") != mailbox_email:
        raise ValidationError("mail account email mismatch")
    _, folders = mail.request("GET", "/api/v1/mail/folders", expected={200})
    folders_obj = require_dict(folders, "mail folders")
    folder_items = folders_obj.get("items")
    if not isinstance(folder_items, list) or not folder_items:
        raise ValidationError("webmail folders listing is empty")
    checks.append(Check("webmail_account_folders", True, f"{len(folder_items)} folders available"))

    mail.request(
        "POST",
        "/api/v1/mail/auth/logout",
        body=None,
        csrf_cookie="dmail_mail_csrf",
        expected={204},
    )
    _, after_logout = mail.request("GET", "/api/v1/mail/auth/session", expected={200})
    after_logout_obj = require_dict(after_logout, "mail session after logout")
    if after_logout_obj.get("authenticated"):
        raise ValidationError("webmail session remained authenticated after logout")
    checks.append(Check("webmail_logout", True, "webmail session revoked on logout"))

    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE

    try:
        imap = imaplib.IMAP4(imap_host, imap_port, timeout=15)
    except OSError as error:
        raise ValidationError(f"IMAP connection to {imap_host}:{imap_port} failed: {error}") from error
    try:
        capabilities = " ".join(
            item.decode("ascii", "replace") if isinstance(item, bytes) else str(item)
            for item in imap.capabilities
        ).upper()
        if "STARTTLS" in capabilities:
            imap.starttls(ssl_context=ssl_context)
        login_type, _ = imap.login(mailbox_email, mailbox_password)
        if login_type != "OK":
            raise ValidationError("IMAP login was rejected")
        select_type, select_data = imap.select("INBOX")
        if select_type != "OK":
            raise ValidationError("IMAP SELECT INBOX failed")
        list_type, listed_folders = imap.list()
        if list_type != "OK" or not listed_folders:
            raise ValidationError("IMAP LIST returned no folders")
        checks.append(
            Check("imap_login", True, f"IMAP login on {imap_host}:{imap_port}; INBOX selectable")
        )
    finally:
        try:
            imap.logout()
        except Exception:
            pass

    with socket.create_connection((smtp_host, smtp_port), timeout=15) as probe:
        banner_bytes = probe.recv(512)
    banner = banner_bytes.decode("utf-8", "replace")
    if not banner.startswith("220"):
        raise ValidationError(f"SMTP greeting returned unexpected banner: {banner[:80]!r}")
    greeting_host = normalize_host(mail_host)
    if greeting_host and greeting_host not in banner.lower():
        raise ValidationError(f"SMTP banner did not include expected mail hostname {mail_host}")

    smtp = smtplib.SMTP(smtp_host, smtp_port, timeout=15)
    try:
        smtp.ehlo()
        if smtp.has_extn("starttls"):
            smtp.starttls(context=ssl_context)
            smtp.ehlo()
        auth_code, _ = smtp.login(mailbox_email, mailbox_password)
        if auth_code != 235:
            raise ValidationError("SMTP AUTH was rejected")
        checks.append(
            Check(
                "smtp_login",
                True,
                f"SMTP AUTH on {smtp_host}:{smtp_port}; banner matches {mail_host}",
            )
        )
    finally:
        try:
            smtp.quit()
        except Exception:
            smtp.close()

    _, audit = admin.request("GET", "/api/v1/admin/audit-logs?limit=100", expected={200})
    audit_obj = require_dict(audit, "audit logs")
    entries = audit_obj.get("items")
    if not isinstance(entries, list):
        raise ValidationError("audit log response has no items array")
    actions = {str(entry.get("action")) for entry in entries if isinstance(entry, dict)}
    required_actions = {
        "setup.completed",
        "auth.totp_enabled",
        "domain.created",
        "domain.dkim_rotated",
        "mailbox.created",
        "mailbox.alias_created",
    }
    missing_actions = sorted(required_actions - actions)
    checks.append(
        Check(
            "audit_trail",
            not missing_actions,
            (
                "expected admin/domain/mailbox audit actions recorded"
                if not missing_actions
                else f"missing audit actions: {', '.join(missing_actions)}"
            ),
        )
    )
    if missing_actions:
        raise ValidationError(f"audit trail missing actions: {', '.join(missing_actions)}")

    return checks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run U2 local validation against a fresh Dmail stack")
    parser.add_argument("--env-file", default=".env", help="Dmail env file (default: .env)")
    parser.add_argument("--base-url", help="Dmail base URL (default: http://127.0.0.1:<DMAIL_HTTP_PORT>)")
    parser.add_argument("--domain", help="Test domain (default: u2.<DMAIL_PRIMARY_DOMAIN>)")
    parser.add_argument("--mail-host", help="Expected mail hostname (default: DMAIL_MAIL_HOSTNAME)")
    parser.add_argument("--imap-host", default="127.0.0.1", help="IMAP host to connect to")
    parser.add_argument("--imap-port", type=int, help="IMAP port (default: STALWART_IMAP_PORT or 143)")
    parser.add_argument("--smtp-host", default="127.0.0.1", help="SMTP submission host to connect to")
    parser.add_argument("--smtp-port", type=int, help="SMTP submission port (default: STALWART_SUBMISSION_PORT or 587)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON result")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow running against a non-loopback host (dangerous; initializes setup)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    env_path = pathlib.Path(args.env_file)
    if not env_path.is_file():
        print(f"error: env file not found: {env_path}", file=sys.stderr)
        return 2
    env = parse_env_file(env_path)
    base_url = args.base_url or f"http://127.0.0.1:{env.get('DMAIL_HTTP_PORT', '8080')}"
    primary_domain = normalize_host(env.get("DMAIL_PRIMARY_DOMAIN", "example.test")) or "example.test"
    domain = normalize_host(args.domain or f"{DEFAULT_DOMAIN_PREFIX}.{primary_domain}")
    mail_host = normalize_host(args.mail_host or env.get("DMAIL_MAIL_HOSTNAME", "") or f"mail.{domain}")
    imap_port = args.imap_port or int(env.get("STALWART_IMAP_PORT", "143"))
    smtp_port = args.smtp_port or int(env.get("STALWART_SUBMISSION_PORT", "587"))
    try:
        checks = run_validation(
            base_url=base_url,
            env=env,
            domain=domain,
            mail_host=mail_host,
            imap_host=args.imap_host,
            imap_port=imap_port,
            smtp_host=args.smtp_host,
            smtp_port=smtp_port,
            allow_non_loopback=args.allow_non_loopback,
        )
    except (ValidationError, OSError, smtplib.SMTPException, imaplib.IMAP4.error) as error:
        message = str(error)
        if args.json:
            print(json.dumps({"success": False, "error": message}, ensure_ascii=False))
        else:
            print(f"U2 VALIDATION FAILED: {message}", file=sys.stderr)
        return 1
    success = all(check.ok for check in checks)
    result = {
        "success": success,
        "base_url": base_url,
        "domain": domain,
        "mail_host": mail_host,
        "imap_port": imap_port,
        "smtp_port": smtp_port,
        "checks": [{"name": check.name, "ok": check.ok, "detail": check.detail} for check in checks],
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"U2 local validation for {base_url}")
        print(f"Domain: {domain} · Mail host: {mail_host}")
        for check in checks:
            print(f"[{'ok' if check.ok else 'fail'}] {check.name}: {check.detail}")
        print("U2 VALIDATION PASSED" if success else "U2 VALIDATION FAILED")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
