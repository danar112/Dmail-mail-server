#!/usr/bin/env python3
"""Repeatable U4 local security and resilience validation for Dmail.

Runs against a fresh local Compose stack: verifies HTTP security headers and
strict CSP metadata, Docker port bindings (loopback admin/optional ports),
Dmail container hardening and absence of the Docker socket, TLS on mail
listeners, unauthenticated/CSRF rejection, admin and mailbox brute-force
lockout, Dmail restart persistence, and clear errors plus recovery during a
Stalwart outage.

Generated passwords, TOTP secrets, cookies, and recovery codes stay in memory
only and are never printed.
"""

from __future__ import annotations

import argparse
import html
import json
import pathlib
import re
import secrets
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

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
)

EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "frame-ancestors 'none'",
}


class CspMetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.csp_contents: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        values = {name.lower(): value or "" for name, value in attrs}
        if values.get("http-equiv", "").lower() == "content-security-policy":
            self.csp_contents.append(values.get("content", ""))


def extract_csp_meta(html_text: str) -> list[str]:
    parser = CspMetaParser()
    parser.feed(html_text)
    return [html.unescape(content) for content in parser.csp_contents if content.strip()]


def parse_csp_directives(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def evaluate_csp_meta(policy: str) -> tuple[bool, str]:
    directives = parse_csp_directives(policy)
    script_sources = [value.lower() for value in directives.get("script-src", [])]
    if "script-src" not in directives:
        return False, "meta CSP has no script-src directive"
    if "'unsafe-inline'" in script_sources or "'unsafe-eval'" in script_sources:
        return False, "meta CSP script-src contains unsafe-inline/unsafe-eval"
    if "'self'" not in script_sources:
        return False, "meta CSP script-src does not allow 'self'"
    hashes = [value for value in script_sources if value.startswith("'sha256-")]
    if not hashes:
        return False, "meta CSP script-src has no sha256 hash for SvelteKit inline bootstrap"
    default_src = [value.lower() for value in directives.get("default-src", [])]
    if default_src != ["'self'"]:
        return False, f"meta CSP default-src is not 'self' ({default_src})"
    object_src = [value.lower() for value in directives.get("object-src", [])]
    if object_src != ["'none'"]:
        return False, "meta CSP object-src is not 'none'"
    return True, f"strict hash CSP with {len(hashes)} script hash(es), no unsafe-inline/unsafe-eval"


def evaluate_security_headers(headers: dict[str, str]) -> tuple[bool, str]:
    missing = []
    for name, expected in EXPECTED_HEADERS.items():
        if headers.get(name) != expected:
            missing.append(f"{name}={headers.get(name)!r} (expected {expected!r})")
    if missing:
        return False, "; ".join(missing)
    return True, "X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, HSTS, and frame-ancestors CSP present"


def host_port_bindings(port_map: dict, container_port: str) -> list[tuple[str, str]]:
    entries = port_map.get(container_port)
    if not isinstance(entries, list):
        return []
    bindings: list[tuple[str, str]] = []
    for entry in entries:
        if isinstance(entry, dict):
            bindings.append((str(entry.get("HostIp") or ""), str(entry.get("HostPort") or "")))
    return bindings


def http_get(url: str, timeout: float = 15.0) -> tuple[int, dict[str, str], str]:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            headers = {name.lower(): value for name, value in response.headers.items()}
            body = response.read().decode("utf-8", errors="replace")
            return status, headers, body
    except urllib.error.HTTPError as error:
        headers = {name.lower(): value for name, value in error.headers.items()}
        body = error.read().decode("utf-8", errors="replace")
        error.close()
        return error.code, headers, body


def docker_output(args: list[str]) -> str:
    completed = subprocess.run(args, capture_output=True, text=True, timeout=60, check=False)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()[-1:] or ["docker command failed"]
        raise ValidationError(f"docker {' '.join(args[:2])} failed: {detail[0]}")
    return completed.stdout.strip()


def compose_container(project: str, service: str) -> str:
    names = [
        line.strip()
        for line in docker_output(
            [
                "docker",
                "ps",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
                "--format",
                "{{.Names}}",
            ]
        ).splitlines()
        if line.strip()
    ]
    if len(names) != 1:
        raise ValidationError(
            f"expected exactly one `{service}` container for Compose project `{project}`, found {len(names)}"
        )
    return names[0]


def docker_inspect(container: str) -> dict:
    raw = docker_output(["docker", "inspect", container])
    payload = json.loads(raw)
    if not isinstance(payload, list) or not payload:
        raise ValidationError(f"docker inspect {container} returned no data")
    return payload[0]


def wait_for_http_status(
    client: ApiClient,
    method: str,
    path: str,
    *,
    expected_statuses: set[int],
    timeout: float = 90.0,
    interval: float = 1.0,
) -> tuple[int | None, object | None]:
    deadline = time.monotonic() + timeout
    last: tuple[int | None, object | None] = (None, None)
    while time.monotonic() < deadline:
        try:
            status, body = client.request(method, path, expected=None)
            last = (status, body)
            if status in expected_statuses:
                return status, body
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(interval)
    return last


def setup_fresh_admin(
    *, base_url: str, env: dict[str, str], domain: str
) -> tuple[ApiClient, str]:
    setup_token = env.get("DMAIL_SETUP_TOKEN", "")
    if not setup_token:
        raise ValidationError("DMAIL_SETUP_TOKEN is required in the env file")
    admin = ApiClient(base_url)
    status, setup_status = admin.request("GET", "/api/v1/setup/status", expected={200})
    del status
    setup_obj = setup_status if isinstance(setup_status, dict) else {}
    if not setup_obj.get("setup_required") or not setup_obj.get("setup_available"):
        raise ValidationError(
            "setup is not required/available; U4 validation must run against a fresh local stack"
        )
    admin_email = f"u4-admin@{normalize_host(domain)}"
    admin_password = secrets.token_urlsafe(24)
    admin.request(
        "POST",
        "/api/v1/setup",
        {"name": "U4 Validation Admin", "email": admin_email, "password": admin_password},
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
    secret_value = (totp_setup if isinstance(totp_setup, dict) else {}).get("secret")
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
    return admin, admin_email


def tls_probe(
    host: str, port: int, server_hostname: str, *, smtp_starttls: bool = False
) -> tuple[str, int, str]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if smtp_starttls:
        smtp = smtplib.SMTP(host, port, timeout=15)
        try:
            smtp.ehlo()
            if not smtp.has_extn("starttls"):
                raise ValidationError(f"SMTP port {port} did not advertise STARTTLS")
            smtp.starttls(context=context)
            smtp.ehlo()
            if smtp.sock is None:
                raise ValidationError(f"SMTP STARTTLS on port {port} did not establish TLS")
            version = smtp.sock.version() or ""
            cipher = smtp.sock.cipher()
            cert = smtp.sock.getpeercert(binary_form=True)
        finally:
            try:
                smtp.quit()
            except Exception:
                smtp.close()
    else:
        with socket.create_connection((host, port), timeout=15) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname) as tls:
                version = tls.version() or ""
                cipher = tls.cipher()
                cert = tls.getpeercert(binary_form=True)
    if version not in {"TLSv1.2", "TLSv1.3"}:
        raise ValidationError(f"port {port} negotiated unexpected TLS version {version or 'none'}")
    if not cipher or int(cipher[2]) < 128:
        raise ValidationError(f"port {port} negotiated no strong cipher")
    if not cert:
        raise ValidationError(f"port {port} presented no certificate")
    return version, int(cipher[2]), str(cipher[0])


def run_validation(
    *,
    base_url: str,
    env: dict[str, str],
    project: str,
    domain: str,
    mail_host: str,
    allow_non_loopback: bool = False,
) -> tuple[list[Check], list[str]]:
    parsed_url = urllib.parse.urlparse(base_url)
    if not parsed_url.scheme.startswith("http") or not parsed_url.hostname:
        raise ValidationError("--base-url must be an http:// or https:// URL")
    if parsed_url.hostname not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise ValidationError(
            "refusing to initialize a non-loopback host; pass --allow-non-loopback explicitly if intentional"
        )

    checks: list[Check] = []
    notes = [
        "Disk-full and S3-outage notification paths are covered by automated integration tests; this local validation does not destructively fill disks or contact external S3 endpoints.",
        "HSTS is emitted on responses but browsers only honor it over HTTPS; a TLS-terminating reverse proxy should preserve the header.",
    ]

    admin, admin_email = setup_fresh_admin(base_url=base_url, env=env, domain=domain)
    checks.append(Check("healthz_setup", True, "fresh setup and verified superadmin session created"))

    # 1) HTTP security headers and strict CSP metadata.
    for path in ("/healthz", "/api/v1/meta", "/", "/admin"):
        status, headers, body = http_get(base_url.rstrip("/") + path)
        if status != 200:
            raise ValidationError(f"GET {path} returned HTTP {status}")
        slug = "root" if path == "/" else path.strip("/").replace("/", "_").replace("-", "_")
        headers_ok, headers_detail = evaluate_security_headers(headers)
        checks.append(Check(f"security_headers_{slug}", headers_ok, headers_detail))
        if not headers_ok:
            raise ValidationError(f"security headers failed on {path}: {headers_detail}")
        if path in ("/", "/admin"):
            csp_values = extract_csp_meta(body)
            if not csp_values:
                raise ValidationError(f"static HTML for {path} has no meta CSP")
            csp_ok, csp_detail = evaluate_csp_meta(csp_values[0])
            checks.append(Check(f"strict_csp_meta_{slug}", csp_ok, csp_detail))
            if not csp_ok:
                raise ValidationError(f"meta CSP failed on {path}: {csp_detail}")

    # 2) Container hardening, no Docker socket, loopback/optional port bindings.
    dmail_container = compose_container(project, "dmail")
    stalwart_container = compose_container(project, "stalwart")
    dmail_inspect = docker_inspect(dmail_container)
    stalwart_inspect = docker_inspect(stalwart_container)
    dmail_host = dmail_inspect.get("HostConfig", {})
    dmail_mounts = dmail_inspect.get("Mounts", [])
    hardening_problems = []
    if dmail_host.get("ReadonlyRootfs") is not True:
        hardening_problems.append("read_only rootfs is not enabled")
    if "ALL" not in (dmail_host.get("CapDrop") or []):
        hardening_problems.append("cap_drop ALL is missing")
    if not any("no-new-privileges" in str(item) for item in (dmail_host.get("SecurityOpt") or [])):
        hardening_problems.append("no-new-privileges is missing")
    if not any(str(key).startswith("/tmp") for key in (dmail_host.get("Tmpfs") or {})):
        hardening_problems.append("/tmp tmpfs is missing")
    if any("docker.sock" in str(mount.get("Source", "")) or "docker.sock" in str(mount.get("Destination", "")) for mount in dmail_mounts if isinstance(mount, dict)):
        hardening_problems.append("Docker socket is mounted")
    checks.append(
        Check(
            "dmail_container_hardening",
            not hardening_problems,
            "read-only rootfs, cap_drop ALL, no-new-privileges, /tmp tmpfs, no Docker socket"
            if not hardening_problems
            else "; ".join(hardening_problems),
        )
    )
    if hardening_problems:
        raise ValidationError("Dmail container hardening failed: " + "; ".join(hardening_problems))

    dmail_ports = dmail_inspect.get("NetworkSettings", {}).get("Ports", {})
    stalwart_ports = stalwart_inspect.get("NetworkSettings", {}).get("Ports", {})
    expected_bindings = [
        ("dmail_http_loopback", dmail_ports, "8080/tcp", env.get("DMAIL_HTTP_PORT", "8080"), "127.0.0.1"),
        ("stalwart_http_loopback", stalwart_ports, "8080/tcp", env.get("STALWART_HTTP_PORT", "8081"), "127.0.0.1"),
        ("pop3s_optional_loopback", stalwart_ports, "995/tcp", env.get("STALWART_POP3S_PORT", "995"), "127.0.0.1"),
        ("sieve_optional_loopback", stalwart_ports, "4190/tcp", env.get("STALWART_SIEVE_PORT", "4190"), "127.0.0.1"),
    ]
    for name, port_map, container_port, expected_host_port, expected_host_ip in expected_bindings:
        bindings = host_port_bindings(port_map, container_port)
        ok = any(host_port == expected_host_port and host_ip == expected_host_ip for host_ip, host_port in bindings)
        detail = f"{container_port} bound to {expected_host_ip}:{expected_host_port}" if ok else f"{container_port} bindings={bindings}, expected {expected_host_ip}:{expected_host_port}"
        checks.append(Check(name, ok, detail))
        if not ok:
            raise ValidationError(f"port binding check failed for {name}: {detail}")

    public_ports = [
        ("smtp", "25/tcp", env.get("STALWART_SMTP_PORT", "25")),
        ("submission", "587/tcp", env.get("STALWART_SUBMISSION_PORT", "587")),
        ("submissions", "465/tcp", env.get("STALWART_SUBMISSIONS_PORT", "465")),
        ("imap", "143/tcp", env.get("STALWART_IMAP_PORT", "143")),
        ("imaps", "993/tcp", env.get("STALWART_IMAPS_PORT", "993")),
    ]
    public_problems = []
    for name, container_port, expected_host_port in public_ports:
        bindings = host_port_bindings(stalwart_ports, container_port)
        if not any(host_port == expected_host_port and host_ip != "127.0.0.1" for host_ip, host_port in bindings):
            public_problems.append(f"{name} {container_port} bindings={bindings}, expected host port {expected_host_port}")
    checks.append(
        Check(
            "public_mail_port_bindings",
            not public_problems,
            "SMTP/submission/submissions/IMAP/IMAPS mapped to configured host ports"
            if not public_problems
            else "; ".join(public_problems),
        )
    )
    if public_problems:
        raise ValidationError("public mail port binding check failed: " + "; ".join(public_problems))

    # 3) TLS on mail listeners.
    tls_targets = [
        ("imaps_tls", int(env.get("STALWART_IMAPS_PORT", "993")), False),
        ("smtps_tls", int(env.get("STALWART_SUBMISSIONS_PORT", "465")), False),
        ("submission_starttls", int(env.get("STALWART_SUBMISSION_PORT", "587")), True),
    ]
    for name, port, starttls in tls_targets:
        version, bits, cipher_name = tls_probe("127.0.0.1", port, mail_host, smtp_starttls=starttls)
        checks.append(Check(name, True, f"TLS {version} on 127.0.0.1:{port} cipher {cipher_name} ({bits}-bit)"))

    # 4) Authentication/CSRF gates.
    anonymous = ApiClient(base_url)
    status, body = anonymous.request("GET", "/api/v1/admin/domains", expected=None)
    code = body.get("code") if isinstance(body, dict) else None
    if status not in (401, 403):
        raise ValidationError(f"unauthenticated admin API was not rejected (HTTP {status})")
    checks.append(Check("unauthenticated_admin_rejected", True, f"anonymous GET /api/v1/admin/domains -> HTTP {status} ({code})"))

    status, body = admin.request(
        "POST",
        "/api/v1/admin/domains",
        {"name": f"csrf-check.{domain}"},
        expected=None,
    )
    code = body.get("code") if isinstance(body, dict) else None
    if status != 403 or code != "invalid_csrf_token":
        raise ValidationError(f"CSRF check failed: HTTP {status}, code {code}")
    checks.append(Check("csrf_enforced", True, "mutation without CSRF header rejected with 403 invalid_csrf_token"))

    # 5) Brute-force lockout for a secondary admin and a mailbox.
    lockout_admin_email = f"u4-lockout@{domain}"
    lockout_admin_password = secrets.token_urlsafe(24)
    admin.request(
        "POST",
        "/api/v1/admin/admins",
        {
            "name": "U4 Lockout Admin",
            "email": lockout_admin_email,
            "password": lockout_admin_password,
            "role": "admin",
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    lockout_client = ApiClient(base_url)
    wrong_attempt_statuses = []
    for _ in range(5):
        status, body = lockout_client.request(
            "POST",
            "/api/v1/auth/login",
            {"email": lockout_admin_email, "password": "wrong password for lockout test"},
            expected=None,
        )
        wrong_attempt_statuses.append(status)
    if wrong_attempt_statuses != [401, 401, 401, 401, 401]:
        raise ValidationError(f"unexpected admin failed-login statuses: {wrong_attempt_statuses}")
    status, body = lockout_client.request(
        "POST",
        "/api/v1/auth/login",
        {"email": lockout_admin_email, "password": lockout_admin_password},
        expected=None,
    )
    code = body.get("code") if isinstance(body, dict) else None
    if status != 429 or code != "too_many_attempts":
        raise ValidationError(f"admin lockout not enforced: HTTP {status}, code {code}")
    checks.append(Check("admin_bruteforce_lockout", True, "5 failed admin logins locked the account (correct password -> 429 too_many_attempts)"))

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
    mailbox_password = secrets.token_urlsafe(24)
    mailbox_email = f"u4-victim@{domain}"
    admin.request(
        "POST",
        "/api/v1/admin/mailboxes",
        {
            "name": "u4-victim",
            "domain_id": domain_id,
            "password": mailbox_password,
            "description": "U4 lockout mailbox",
            "quota_mb": 256,
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    mail_lock_client = ApiClient(base_url)
    mail_wrong_statuses = []
    for _ in range(5):
        status, body = mail_lock_client.request(
            "POST",
            "/api/v1/mail/auth/login",
            {"email": mailbox_email, "password": "wrong mailbox password for lockout test"},
            expected=None,
        )
        mail_wrong_statuses.append(status)
    if mail_wrong_statuses != [401, 401, 401, 401, 401]:
        raise ValidationError(f"unexpected mailbox failed-login statuses: {mail_wrong_statuses}")
    status, body = mail_lock_client.request(
        "POST",
        "/api/v1/mail/auth/login",
        {"email": mailbox_email, "password": mailbox_password},
        expected=None,
    )
    code = body.get("code") if isinstance(body, dict) else None
    if status != 429 or code != "too_many_attempts":
        raise ValidationError(f"mailbox lockout not enforced: HTTP {status}, code {code}")
    checks.append(Check("mailbox_bruteforce_lockout", True, "5 failed mailbox logins locked the account (correct password -> 429 too_many_attempts)"))

    # 6) Restart Dmail and validate session/data persistence and recovery.
    docker_output(["docker", "restart", dmail_container])
    status, _ = wait_for_http_status(
        admin, "GET", "/healthz", expected_statuses={200}, timeout=90.0
    )
    if status != 200:
        raise ValidationError("Dmail did not become healthy after restart")
    status, session = wait_for_http_status(
        admin, "GET", "/api/v1/auth/session", expected_statuses={200}, timeout=30.0
    )
    session_obj = session if isinstance(session, dict) else {}
    if status != 200 or not session_obj.get("authenticated") or not session_obj.get("verified"):
        raise ValidationError("admin session did not survive Dmail restart")
    status, overview = admin.request("GET", "/api/v1/admin/overview", expected=None)
    if status != 200 or not isinstance(overview, dict):
        raise ValidationError(f"admin overview unavailable after Dmail restart (HTTP {status})")
    checks.append(Check("dmail_restart_recovery", True, f"container {dmail_container} restarted; health, session, and admin overview recovered"))

    # 7) Stalwart outage: Dmail stays up, returns a clear error, and recovers.
    stalwart_stopped = False
    try:
        docker_output(["docker", "stop", stalwart_container])
        stalwart_stopped = True
        status, _ = wait_for_http_status(
            admin, "GET", "/healthz", expected_statuses={200}, timeout=30.0
        )
        if status != 200:
            raise ValidationError("Dmail health endpoint failed while Stalwart was stopped")
        status, session = admin.request("GET", "/api/v1/auth/session", expected=None)
        if status != 200 or not isinstance(session, dict) or not session.get("authenticated"):
            raise ValidationError("Dmail session API failed while Stalwart was stopped")
        status, body = admin.request("GET", "/api/v1/admin/domains", expected=None)
        code = body.get("code") if isinstance(body, dict) else None
        message = body.get("error") or body.get("message") if isinstance(body, dict) else None
        if status is None or status < 500:
            raise ValidationError(f"expected 5xx clear error during Stalwart outage, got HTTP {status}")
        checks.append(
            Check(
                "stalwart_outage_clear_error",
                True,
                f"Dmail stayed healthy; admin domain API returned HTTP {status} ({code}) during Stalwart outage",
            )
        )
    finally:
        if stalwart_stopped:
            docker_output(["docker", "start", stalwart_container])

    deadline = time.monotonic() + 120.0
    recovered = False
    last_status: int | None = None
    while time.monotonic() < deadline:
        try:
            status, body = admin.request("GET", "/api/v1/admin/domains", expected=None)
            last_status = status
            if status == 200 and isinstance(body, dict):
                items = body.get("items")
                if isinstance(items, list) and any(
                    isinstance(item, dict) and item.get("name") == normalize_host(domain)
                    for item in items
                ):
                    recovered = True
                    break
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(1.0)
    checks.append(
        Check(
            "stalwart_recovery",
            recovered,
            f"Stalwart restarted; domain API recovered and still lists {domain}"
            if recovered
            else f"Stalwart did not recover before timeout (last HTTP {last_status})",
        )
    )
    if not recovered:
        raise ValidationError("Dmail did not recover after Stalwart restart")

    return checks, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run U4 local security/resilience validation against a fresh Dmail stack")
    parser.add_argument("--env-file", default=".env", help="Dmail env file (default: .env)")
    parser.add_argument("--project", default="dmail", help="Docker Compose project name (default: dmail)")
    parser.add_argument("--base-url", help="Dmail base URL (default: http://127.0.0.1:<DMAIL_HTTP_PORT>)")
    parser.add_argument("--domain", help="Test domain (default: u4.<DMAIL_PRIMARY_DOMAIN>)")
    parser.add_argument("--mail-host", help="Expected mail hostname (default: DMAIL_MAIL_HOSTNAME)")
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
    domain = normalize_host(args.domain or f"u4.{primary_domain}")
    mail_host = normalize_host(args.mail_host or env.get("DMAIL_MAIL_HOSTNAME", "") or f"mail.{domain}")
    try:
        checks, notes = run_validation(
            base_url=base_url,
            env=env,
            project=args.project,
            domain=domain,
            mail_host=mail_host,
            allow_non_loopback=args.allow_non_loopback,
        )
    except (ValidationError, OSError, smtplib.SMTPException) as error:
        if args.json:
            print(json.dumps({"success": False, "error": str(error)}, ensure_ascii=False))
        else:
            print(f"U4 VALIDATION FAILED: {error}", file=sys.stderr)
        return 1
    success = all(check.ok for check in checks)
    result = {
        "success": success,
        "base_url": base_url,
        "project": args.project,
        "domain": domain,
        "mail_host": mail_host,
        "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in checks],
        "notes": notes,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"U4 local validation for {base_url} (project {args.project})")
        print(f"Domain: {domain} · Mail host: {mail_host}")
        for check in checks:
            print(f"[{'ok' if check.ok else 'fail'}] {check.name}: {check.detail}")
        for note in notes:
            print(f"[note] {note}")
        print("U4 VALIDATION PASSED" if success else "U4 VALIDATION FAILED")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
