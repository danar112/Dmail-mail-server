#!/usr/bin/env python3
"""Repeatable U3 local validation for Dmail + Stalwart mail flow.

Runs against a *fresh* local Compose stack started by ``scripts/setup.sh``:
superadmin setup + TOTP, a test domain with DKIM, two test mailboxes, a real
SMTP submission -> webmail delivery, a real webmail -> IMAP delivery, app
password client authentication, DNS record checks (SPF/DKIM/DMARC), and an
unauthenticated open-relay rejection check.

Generated passwords, TOTP secrets, app-password secrets, cookies, and recovery
codes stay in memory only and are never printed.
"""

from __future__ import annotations

import argparse
import email
import email.header
import email.message
import email.utils
import imaplib
import json
import pathlib
import secrets
import smtplib
import socket
import ssl
import sys
import time
import urllib.parse

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from u2_validation import (  # noqa: E402
    LOOPBACK_HOSTS,
    ApiClient,
    Check,
    ValidationError,
    decode_base32,
    normalize_host,
    parse_env_file,
    totp_at,
    validate_zone_records,
)

APP_PASSWORD_LABEL = "U3 local validation client"
POLL_TIMEOUT_SECONDS = 30.0


def build_plain_message(sender: str, recipient: str, subject: str, body: str) -> email.message.EmailMessage:
    message = email.message.EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)
    return message


def _decode_header_value(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in email.header.decode_header(value):
        if isinstance(chunk, bytes):
            parts.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            parts.append(chunk)
    return "".join(parts).strip()


def parse_rfc822_message(raw: bytes) -> dict[str, object]:
    message = email.message_from_bytes(raw)
    bodies: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_maintype() == "multipart":
                continue
            if part.get_content_type() != "text/plain":
                continue
            payload = part.get_payload(decode=True) or b""
            bodies.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = message.get_payload(decode=True)
        if isinstance(payload, bytes):
            bodies.append(payload.decode(message.get_content_charset() or "utf-8", errors="replace"))
        elif isinstance(message.get_payload(), str):
            bodies.append(str(message.get_payload()))
    from_addresses = [
        address
        for _, address in email.utils.getaddresses([str(message.get("From", ""))])
        if address
    ]
    to_addresses = [
        address
        for _, address in email.utils.getaddresses([str(message.get("To", ""))])
        if address
    ]
    return {
        "subject": _decode_header_value(message.get("Subject")),
        "from": from_addresses,
        "to": to_addresses,
        "body": "\n".join(bodies),
        "dkim_signature": message.get("DKIM-Signature") is not None,
        "message_id": str(message.get("Message-ID", "")),
    }


def ssl_context_for_loopback() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def login_mailbox_webmail(base_url: str, email_address: str, password: str) -> ApiClient:
    client = ApiClient(base_url)
    _, response = client.request(
        "POST",
        "/api/v1/mail/auth/login",
        {"email": email_address, "password": password},
        expected={200},
    )
    login = response if isinstance(response, dict) else {}
    if login.get("next") is not None:
        raise ValidationError("webmail login unexpectedly requires TOTP")
    return client


def mailbox_folders(client: ApiClient) -> list[dict]:
    _, response = client.request("GET", "/api/v1/mail/folders", expected={200})
    if not isinstance(response, dict) or not isinstance(response.get("items"), list):
        raise ValidationError("webmail folders response has no items array")
    return [item for item in response["items"] if isinstance(item, dict)]


def folder_id_for_role(client: ApiClient, role: str) -> str:
    for folder in mailbox_folders(client):
        if folder.get("role") == role and isinstance(folder.get("id"), str):
            return str(folder["id"])
    raise ValidationError(f"webmail {role} folder was not found")


def webmail_messages(client: ApiClient, mailbox_id: str | None = None) -> list[dict]:
    params = {"limit": "50", "group_threads": "false"}
    if mailbox_id:
        params["mailbox_id"] = mailbox_id
    query = urllib.parse.urlencode(params)
    _, response = client.request("GET", f"/api/v1/mail/messages?{query}", expected={200})
    if not isinstance(response, dict) or not isinstance(response.get("items"), list):
        raise ValidationError("webmail message list has no items array")
    return [item for item in response["items"] if isinstance(item, dict)]


def wait_for_webmail_message(
    client: ApiClient, subject: str, mailbox_id: str | None = None
) -> dict:
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        for item in webmail_messages(client, mailbox_id):
            if item.get("subject") == subject and isinstance(item.get("id"), str):
                return item
        time.sleep(0.5)
    raise ValidationError(f"webmail message not received before timeout: {subject}")


def get_webmail_detail(client: ApiClient, message_id: str) -> dict:
    _, response = client.request(
        "GET", f"/api/v1/mail/messages/{urllib.parse.quote(message_id)}", expected={200}
    )
    if not isinstance(response, dict):
        raise ValidationError("webmail message detail is not a JSON object")
    return response


def smtp_send_local(
    host: str,
    port: int,
    email_address: str,
    password: str,
    recipient: str,
    subject: str,
    body: str,
) -> None:
    context = ssl_context_for_loopback()
    smtp = smtplib.SMTP(host, port, timeout=15)
    try:
        smtp.ehlo()
        if smtp.has_extn("starttls"):
            smtp.starttls(context=context)
            smtp.ehlo()
        auth_code, _ = smtp.login(email_address, password)
        if auth_code != 235:
            raise ValidationError("SMTP submission AUTH was rejected")
        message = build_plain_message(email_address, recipient, subject, body)
        refused = smtp.send_message(message)
        if refused:
            raise ValidationError(f"SMTP submission refused recipient(s): {', '.join(refused)}")
    finally:
        try:
            smtp.quit()
        except Exception:
            smtp.close()


def wait_for_imap_message(
    host: str,
    port: int,
    email_address: str,
    password: str,
    subject: str,
) -> dict[str, object]:
    context = ssl_context_for_loopback()
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    imap = imaplib.IMAP4(host, port, timeout=15)
    try:
        capabilities = " ".join(
            item.decode("ascii", "replace") if isinstance(item, bytes) else str(item)
            for item in imap.capabilities
        ).upper()
        if "STARTTLS" in capabilities:
            imap.starttls(ssl_context=context)
        login_type, _ = imap.login(email_address, password)
        if login_type != "OK":
            raise ValidationError("IMAP login with app password was rejected")
        select_type, _ = imap.select("INBOX")
        if select_type != "OK":
            raise ValidationError("IMAP SELECT INBOX failed")
        while time.monotonic() < deadline:
            search_type, search_data = imap.search(None, "ALL")
            if search_type != "OK" or not search_data:
                time.sleep(0.5)
                continue
            for message_id in search_data[0].split():
                fetch_type, fetch_data = imap.fetch(message_id, "(BODY.PEEK[])")
                if fetch_type != "OK":
                    continue
                raw = None
                for part in fetch_data or []:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], bytes):
                        raw = part[1]
                        break
                if raw is None:
                    continue
                parsed = parse_rfc822_message(raw)
                if parsed["subject"] == subject:
                    return parsed
            time.sleep(0.5)
        raise ValidationError(f"IMAP message not received before timeout: {subject}")
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def unauthenticated_relay_rejected(host: str, port: int) -> tuple[bool, str]:
    smtp = smtplib.SMTP(host, port, timeout=15)
    try:
        smtp.ehlo_or_helo_if_needed()
        sender = "relay-check@external.invalid"
        recipient = "victim@external.invalid"
        mail_code, mail_reply = smtp.mail(sender)
        if mail_code not in (250,):
            detail = mail_reply.decode("utf-8", "replace") if isinstance(mail_reply, bytes) else str(mail_reply)
            return True, f"MAIL FROM rejected with {mail_code} ({detail[:80]})"
        rcpt_code, rcpt_reply = smtp.rcpt(recipient)
        detail = rcpt_reply.decode("utf-8", "replace") if isinstance(rcpt_reply, bytes) else str(rcpt_reply)
        blocked = rcpt_code not in (250, 251)
        return blocked, f"MAIL FROM 250, RCPT TO {rcpt_code} ({detail[:80]})"
    finally:
        try:
            smtp.quit()
        except Exception:
            smtp.close()


def setup_fresh_admin_and_domain(
    *,
    base_url: str,
    env: dict[str, str],
    domain: str,
    mail_host: str,
) -> tuple[ApiClient, str, list[str], list[Check]]:
    setup_token = env.get("DMAIL_SETUP_TOKEN", "")
    if not setup_token:
        raise ValidationError("DMAIL_SETUP_TOKEN is required in the env file")
    admin = ApiClient(base_url)
    checks: list[Check] = []

    _, health = admin.request("GET", "/healthz", expected={200})
    health_obj = health if isinstance(health, dict) else {}
    if health_obj.get("status") != "ok":
        raise ValidationError("healthz did not report status ok")
    checks.append(Check("healthz", True, f"service {health_obj.get('service')} version {health_obj.get('version')}"))

    _, setup_status = admin.request("GET", "/api/v1/setup/status", expected={200})
    setup_obj = setup_status if isinstance(setup_status, dict) else {}
    if not setup_obj.get("setup_required") or not setup_obj.get("setup_available"):
        raise ValidationError(
            "setup is not required/available; U3 validation must run against a fresh local stack"
        )

    admin_email = f"u3-admin@{normalize_host(domain)}"
    admin_password = secrets.token_urlsafe(24)
    admin.request(
        "POST",
        "/api/v1/setup",
        {"name": "U3 Validation Admin", "email": admin_email, "password": admin_password},
        headers={"X-Dmail-Setup-Token": setup_token},
        expected={201},
    )
    admin.request(
        "POST",
        "/api/v1/auth/login",
        {"email": admin_email, "password": admin_password},
        expected={200},
    )
    _, totp_setup = admin.request(
        "POST", "/api/v1/auth/totp/setup", csrf_cookie="dmail_csrf", expected={200}
    )
    totp_obj = totp_setup if isinstance(totp_setup, dict) else {}
    secret_value = totp_obj.get("secret")
    if not isinstance(secret_value, str) or not secret_value:
        raise ValidationError("TOTP setup did not return a secret")
    secret = decode_base32(secret_value)
    admin.request(
        "POST",
        "/api/v1/auth/totp/enable",
        {"code": totp_at(secret, int(time.time()))},
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    checks.append(Check("admin_setup", True, "superadmin setup + TOTP verified"))

    _, created_domain = admin.request(
        "POST",
        "/api/v1/admin/domains",
        {"name": domain},
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    domain_obj = created_domain if isinstance(created_domain, dict) else {}
    domain_id = domain_obj.get("id")
    if not isinstance(domain_id, str) or not domain_id:
        raise ValidationError("domain creation did not return an id")

    _, rotated = admin.request(
        "POST",
        f"/api/v1/admin/domains/{urllib.parse.quote(domain_id)}/dkim/rotate",
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    rotated_obj = rotated if isinstance(rotated, dict) else {}
    new_keys = rotated_obj.get("new_keys")
    selectors = [
        str(key.get("selector", ""))
        for key in (new_keys if isinstance(new_keys, list) else [])
        if isinstance(key, dict) and key.get("selector")
    ]
    if not selectors:
        raise ValidationError("DKIM rotation did not return active selectors")

    _, domains_response = admin.request("GET", "/api/v1/admin/domains", expected={200})
    domains_obj = domains_response if isinstance(domains_response, dict) else {}
    items = domains_obj.get("items")
    listed_domain = next(
        (
            item
            for item in (items if isinstance(items, list) else [])
            if isinstance(item, dict) and item.get("id") == domain_id
        ),
        None,
    )
    if listed_domain is None:
        raise ValidationError("created domain was not returned by the domain list")
    zone = listed_domain.get("dns_zone_file")
    if not isinstance(zone, str) or not zone.strip():
        raise ValidationError("domain has no DNS zone file")
    zone_results = {
        name: (ok, detail) for name, ok, detail in validate_zone_records(zone, domain, mail_host, selectors)
    }
    for name in ("dns.spf", "dns.dmarc", "dns.dkim"):
        ok, detail = zone_results[name]
        checks.append(Check(name, ok, detail))
    missing = [zone_results[name][1] for name in ("dns.spf", "dns.dmarc", "dns.dkim") if not zone_results[name][0]]
    if missing:
        raise ValidationError("DNS policy records failed validation: " + "; ".join(missing))
    return admin, domain_id, selectors, checks


def create_mailbox(
    admin: ApiClient, domain_id: str, name: str, display_name: str
) -> tuple[str, str, str]:
    password = secrets.token_urlsafe(24)
    _, response = admin.request(
        "POST",
        "/api/v1/admin/mailboxes",
        {
            "name": name,
            "domain_id": domain_id,
            "password": password,
            "description": display_name,
            "quota_mb": 512,
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    mailbox = response if isinstance(response, dict) else {}
    mailbox_id = mailbox.get("id")
    email_address = mailbox.get("email")
    if not isinstance(mailbox_id, str) or not isinstance(email_address, str):
        raise ValidationError(f"mailbox creation for {name} returned an unexpected response")
    return mailbox_id, email_address, password


def address_list_contains(addresses: object, expected: str) -> bool:
    if not isinstance(addresses, list):
        return False
    expected = expected.lower()
    return any(
        isinstance(item, dict) and str(item.get("email", "")).lower() == expected
        for item in addresses
    )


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
    smtp25_host: str,
    smtp25_port: int,
    allow_non_loopback: bool = False,
) -> tuple[list[Check], list[str]]:
    parsed_url = urllib.parse.urlparse(base_url)
    if not parsed_url.scheme.startswith("http") or not parsed_url.hostname:
        raise ValidationError("--base-url must be an http:// or https:// URL")
    if parsed_url.hostname not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise ValidationError(
            "refusing to initialize a non-loopback host; pass --allow-non-loopback explicitly if intentional"
        )

    notes = [
        "PTR (reverse DNS) is not verifiable on a loopback-only local stack; verify IPv4/IPv6 PTR on the real public mail host (real-server U3).",
        "SPF/DMARC enforcement and external-provider deliverability (Gmail/Outlook) are not exercised on loopback; zone records are checked and real-server U3 remains pending.",
    ]
    admin, domain_id, _selectors, checks = setup_fresh_admin_and_domain(
        base_url=base_url, env=env, domain=domain, mail_host=mail_host
    )

    _alice_id, alice_email, alice_password = create_mailbox(
        admin, domain_id, "u3-alice", "U3 Alice"
    )
    _bob_id, bob_email, bob_password = create_mailbox(
        admin, domain_id, "u3-bob", "U3 Bob"
    )
    if alice_email != f"u3-alice@{domain}" or bob_email != f"u3-bob@{domain}":
        raise ValidationError("created mailbox addresses did not match the test domain")
    checks.append(Check("mailboxes_created", True, f"{alice_email} and {bob_email} created"))

    alice = login_mailbox_webmail(base_url, alice_email, alice_password)
    bob = login_mailbox_webmail(base_url, bob_email, bob_password)
    checks.append(Check("webmail_sessions", True, "Alice and Bob webmail password sessions active"))

    _, created_app = bob.request(
        "POST",
        "/api/v1/mail/app-passwords",
        {"description": APP_PASSWORD_LABEL, "expires_in_days": 7},
        csrf_cookie="dmail_mail_csrf",
        expected={201},
    )
    app_obj = created_app if isinstance(created_app, dict) else {}
    app_secret = app_obj.get("secret")
    app_id = app_obj.get("id")
    if not isinstance(app_secret, str) or not app_secret or not isinstance(app_id, str) or not app_id:
        raise ValidationError("app password creation did not return a secret and id")
    checks.append(
        Check("client_app_password", True, "label/expiry app password created for SMTP/IMAP client")
    )

    token = secrets.token_hex(4)
    subject_smtp = f"U3 SMTP to webmail {token}"
    body_smtp = f"U3 local SMTP delivery marker {token}"
    smtp_send_local(
        smtp_host,
        smtp_port,
        bob_email,
        app_secret,
        alice_email,
        subject_smtp,
        body_smtp,
    )
    checks.append(
        Check(
            "smtp_submission_send",
            True,
            f"SMTP AUTH submission accepted with app password on {smtp_host}:{smtp_port}",
        )
    )

    received_item = wait_for_webmail_message(alice, subject_smtp)
    detail = get_webmail_detail(alice, str(received_item["id"]))
    if (
        detail.get("subject") != subject_smtp
        or not address_list_contains(detail.get("from"), bob_email)
        or not address_list_contains(detail.get("to"), alice_email)
        or body_smtp not in str(detail.get("text_body") or "")
    ):
        raise ValidationError("Alice webmail did not show the SMTP-delivered message with expected headers/body")
    checks.append(
        Check(
            "smtp_to_webmail",
            True,
            "SMTP submission from Bob delivered to Alice webmail with matching From/To/body",
        )
    )

    subject_webmail = f"U3 webmail to IMAP {token}"
    body_webmail = f"U3 webmail delivery marker {token}"
    _, sent_response = alice.request(
        "POST",
        "/api/v1/mail/messages",
        {"to": bob_email, "subject": subject_webmail, "text_body": body_webmail},
        csrf_cookie="dmail_mail_csrf",
        expected={200},
    )
    sent_obj = sent_response if isinstance(sent_response, dict) else {}
    if sent_obj.get("message") != "Message sent.":
        raise ValidationError("Alice webmail send did not return the success response")
    sent_folder_id = folder_id_for_role(alice, "sent")
    wait_for_webmail_message(alice, subject_webmail, sent_folder_id)
    checks.append(
        Check(
            "webmail_submit",
            True,
            f"Alice webmail sent message accepted and saved in Sent folder",
        )
    )

    parsed = wait_for_imap_message(
        imap_host, imap_port, bob_email, app_secret, subject_webmail
    )
    if (
        parsed.get("subject") != subject_webmail
        or bob_email.lower() not in [str(a).lower() for a in parsed.get("to", [])]
        or alice_email.lower() not in [str(a).lower() for a in parsed.get("from", [])]
        or body_webmail not in str(parsed.get("body", ""))
    ):
        raise ValidationError("Bob IMAP message did not match expected subject/From/To/body")
    checks.append(
        Check(
            "webmail_to_imap",
            True,
            f"Alice webmail message delivered to Bob IMAP mailbox over {imap_host}:{imap_port}",
        )
    )
    if parsed.get("dkim_signature"):
        checks.append(
            Check("local_dkim_signature", True, "IMAP-delivered message carries DKIM-Signature")
        )
    else:
        notes.append(
            "The locally delivered message did not include a DKIM-Signature header; DKIM selector/TXT record was verified in the DNS zone and external-delivery signing remains a real-server U3 check."
        )

    try:
        relay_blocked, relay_detail = unauthenticated_relay_rejected(
            smtp25_host, smtp25_port
        )
    except (OSError, smtplib.SMTPException) as error:
        raise ValidationError(
            f"could not test unauthenticated SMTP relay on {smtp25_host}:{smtp25_port}: {error}"
        ) from error
    checks.append(
        Check(
            "open_relay_blocked",
            relay_blocked,
            f"unauthenticated relay attempt on {smtp25_host}:{smtp25_port}: {relay_detail}",
        )
    )
    if not relay_blocked:
        raise ValidationError("SMTP server accepted an unauthenticated external relay attempt")

    bob.request(
        "DELETE",
        f"/api/v1/mail/app-passwords/{urllib.parse.quote(app_id)}",
        csrf_cookie="dmail_mail_csrf",
        expected={204},
    )
    checks.append(Check("app_password_revoked", True, "client app password revoked"))

    _, audit = admin.request("GET", "/api/v1/admin/audit-logs?limit=100", expected={200})
    audit_obj = audit if isinstance(audit, dict) else {}
    entries = audit_obj.get("items")
    actions = {
        str(entry.get("action"))
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, dict)
    }
    required_actions = {
        "mail.login_succeeded",
        "mail.app_password_created",
        "mail.app_password_revoked",
    }
    missing_actions = sorted(required_actions - actions)
    checks.append(
        Check(
            "audit_trail",
            not missing_actions,
            (
                "webmail login and client app-password audit actions recorded"
                if not missing_actions
                else f"missing audit actions: {', '.join(missing_actions)}"
            ),
        )
    )
    if missing_actions:
        raise ValidationError(f"audit trail missing actions: {', '.join(missing_actions)}")

    return checks, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run U3 local mail-flow validation against a fresh Dmail stack")
    parser.add_argument("--env-file", default=".env", help="Dmail env file (default: .env)")
    parser.add_argument("--base-url", help="Dmail base URL (default: http://127.0.0.1:<DMAIL_HTTP_PORT>)")
    parser.add_argument("--domain", help="Test domain (default: u3.<DMAIL_PRIMARY_DOMAIN>)")
    parser.add_argument("--mail-host", help="Expected mail hostname (default: DMAIL_MAIL_HOSTNAME)")
    parser.add_argument("--imap-host", default="127.0.0.1")
    parser.add_argument("--imap-port", type=int, help="IMAP port (default: STALWART_IMAP_PORT or 143)")
    parser.add_argument("--smtp-host", default="127.0.0.1")
    parser.add_argument("--smtp-port", type=int, help="SMTP submission port (default: STALWART_SUBMISSION_PORT or 587)")
    parser.add_argument("--smtp25-host", default="127.0.0.1")
    parser.add_argument("--smtp25-port", type=int, help="SMTP inbound port (default: STALWART_SMTP_PORT or 25)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--allow-non-loopback", action="store_true")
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
    domain = normalize_host(args.domain or f"u3.{primary_domain}")
    mail_host = normalize_host(args.mail_host or env.get("DMAIL_MAIL_HOSTNAME", "") or f"mail.{domain}")
    imap_port = args.imap_port or int(env.get("STALWART_IMAP_PORT", "143"))
    smtp_port = args.smtp_port or int(env.get("STALWART_SUBMISSION_PORT", "587"))
    smtp25_port = args.smtp25_port or int(env.get("STALWART_SMTP_PORT", "25"))
    try:
        checks, notes = run_validation(
            base_url=base_url,
            env=env,
            domain=domain,
            mail_host=mail_host,
            imap_host=args.imap_host,
            imap_port=imap_port,
            smtp_host=args.smtp_host,
            smtp_port=smtp_port,
            smtp25_host=args.smtp25_host,
            smtp25_port=smtp25_port,
            allow_non_loopback=args.allow_non_loopback,
        )
    except (ValidationError, OSError, smtplib.SMTPException, imaplib.IMAP4.error) as error:
        if args.json:
            print(json.dumps({"success": False, "error": str(error)}, ensure_ascii=False))
        else:
            print(f"U3 VALIDATION FAILED: {error}", file=sys.stderr)
        return 1
    success = all(check.ok for check in checks)
    result = {
        "success": success,
        "base_url": base_url,
        "domain": domain,
        "mail_host": mail_host,
        "imap_port": imap_port,
        "smtp_port": smtp_port,
        "smtp25_port": smtp25_port,
        "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in checks],
        "notes": notes,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"U3 local validation for {base_url}")
        print(f"Domain: {domain} · Mail host: {mail_host}")
        for check in checks:
            print(f"[{'ok' if check.ok else 'fail'}] {check.name}: {check.detail}")
        for note in notes:
            print(f"[note] {note}")
        print("U3 VALIDATION PASSED" if success else "U3 VALIDATION FAILED")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
