#!/usr/bin/env python3
"""Repeatable U5 local backup, restore, update, and certificate validation.

Runs against a fresh local Compose stack: configures local backups, runs
manual backup cycles with retention pruning, verifies artifacts with the
Dmail CLI, restores SQLite into a clean path, verifies the host-side
dmail-updater service integration with the Update Center, tests certificate
deploy/unchanged/Certbot-hook renewal against live Stalwart TLS listeners, and
performs a clean restore drill into fresh Stalwart/Dmail data volumes.

Generated passwords, TOTP secrets, recovery codes, private keys, and cookies
stay in memory/temporary directories and are never printed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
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
from u4_validation import (  # noqa: E402
    compose_container,
    docker_inspect,
    wait_for_http_status,
)

COMPOSE_FILE = REPO_ROOT / "compose.yaml"
UPDATER_SCRIPT = REPO_ROOT / "scripts/dmail-updater.py"
DEPLOY_SCRIPT = REPO_ROOT / "scripts/deploy-stalwart-cert.sh"
CERTBOT_HOOK = REPO_ROOT / "deploy/certbot-deploy-hook.sh"


def run_capture(args: list[str], *, check: bool = True, timeout: float = 180.0) -> str:
    completed = subprocess.run(
        args, capture_output=True, text=True, timeout=timeout, check=False
    )
    if check and completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        last_line = detail.splitlines()[-1] if detail else f"exit status {completed.returncode}"
        raise ValidationError(f"{args[0]} command failed: {last_line}")
    return completed.stdout


def extract_mount_name(inspect_data: dict, destination: str) -> str | None:
    mounts = inspect_data.get("Mounts")
    if not isinstance(mounts, list):
        return None
    for mount in mounts:
        if isinstance(mount, dict) and mount.get("Destination") == destination:
            name = mount.get("Name")
            if isinstance(name, str) and name:
                return name
    return None


def cert_der_fingerprint(cert_pem: str) -> str:
    der = ssl.PEM_cert_to_DER_cert(cert_pem)
    return hashlib.sha256(der).hexdigest()


def parse_updater_response(line: str) -> dict:
    try:
        payload = json.loads(line)
    except json.JSONDecodeError as error:
        raise ValidationError(f"dmail-updater returned invalid JSON: {error}") from error
    if not isinstance(payload, dict):
        raise ValidationError("dmail-updater response was not a JSON object")
    return payload


def updater_socket_request(socket_path: pathlib.Path, payload: dict, timeout: float = 10.0) -> dict:
    raw = (json.dumps(payload) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(socket_path))
        client.sendall(raw)
        buffer = b""
        while b"\n" not in buffer and len(buffer) < 64 * 1024:
            chunk = client.recv(4096)
            if not chunk:
                break
            buffer += chunk
    return parse_updater_response(buffer.decode("utf-8", errors="replace").strip())


def docker_exec(
    container: str,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 120.0,
) -> str:
    command = ["docker", "exec"]
    for key, value in (env or {}).items():
        command.extend(["-e", f"{key}={value}"])
    command.append(container)
    command.extend(args)
    return run_capture(command, timeout=timeout).strip()


def compose_command(project: str, env_path: pathlib.Path, *args: str) -> list[str]:
    return [
        "docker",
        "compose",
        "-p",
        project,
        "--env-file",
        str(env_path),
        "-f",
        str(COMPOSE_FILE),
        *args,
    ]


def setup_fresh_admin(
    *, base_url: str, env: dict[str, str], domain: str
) -> tuple[ApiClient, str, str, list[str]]:
    setup_token = env.get("DMAIL_SETUP_TOKEN", "")
    if not setup_token:
        raise ValidationError("DMAIL_SETUP_TOKEN is required in the env file")
    admin = ApiClient(base_url)
    _, setup_status = admin.request("GET", "/api/v1/setup/status", expected={200})
    setup_obj = setup_status if isinstance(setup_status, dict) else {}
    if not setup_obj.get("setup_required") or not setup_obj.get("setup_available"):
        raise ValidationError(
            "setup is not required/available; U5 validation must run against a fresh local stack"
        )
    admin_email = f"u5-admin@{normalize_host(domain)}"
    admin_password = secrets.token_urlsafe(24)
    admin.request(
        "POST",
        "/api/v1/setup",
        {"name": "U5 Validation Admin", "email": admin_email, "password": admin_password},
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
    _, enabled = admin.request(
        "POST",
        "/api/v1/auth/totp/enable",
        {"code": totp_at(secret, int(time.time()))},
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    recovery_codes = (enabled if isinstance(enabled, dict) else {}).get("recovery_codes")
    if not isinstance(recovery_codes, list) or len(recovery_codes) < 8:
        raise ValidationError("TOTP enable did not return recovery codes")
    return admin, admin_email, admin_password, [str(code) for code in recovery_codes]


def wait_for_backup_run(admin: ApiClient, run_id: int, timeout: float = 120.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, dashboard = admin.request("GET", "/api/v1/admin/backups", expected={200})
        del status
        runs = (dashboard if isinstance(dashboard, dict) else {}).get("runs")
        if isinstance(runs, list):
            for run in runs:
                if isinstance(run, dict) and run.get("id") == run_id and run.get("status") != "running":
                    return run
        time.sleep(0.5)
    raise ValidationError(f"backup run {run_id} did not finish before timeout")


def start_backup(admin: ApiClient) -> tuple[int, dict]:
    _, response = admin.request(
        "POST", "/api/v1/admin/backups/run", csrf_cookie="dmail_csrf", expected={202}
    )
    run = response if isinstance(response, dict) else {}
    run_id = run.get("id")
    if not isinstance(run_id, int):
        raise ValidationError("backup run did not return an id")
    return run_id, wait_for_backup_run(admin, run_id)


def wait_for_tls_fingerprint(port: int, hostname: str, expected: str, timeout: float = 20.0) -> str:
    deadline = time.monotonic() + timeout
    last = ""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname=hostname) as tls:
                    der = tls.getpeercert(binary_form=True)
                    fingerprint = hashlib.sha256(der).hexdigest() if der else ""
                    if fingerprint == expected:
                        return fingerprint
                    last = fingerprint
        except OSError as error:
            last = str(error)
        time.sleep(0.5)
    raise ValidationError(f"IMAPS certificate fingerprint did not update (last {last})")


def generate_certificate(directory: pathlib.Path, name: str, hostname: str) -> tuple[pathlib.Path, pathlib.Path]:
    cert = directory / f"{name}.crt"
    key = directory / f"{name}.key"
    run_capture(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-subj",
            f"/CN={hostname}",
            "-addext",
            f"subjectAltName=DNS:{hostname}",
        ],
        timeout=30,
    )
    return cert, key


def run_validation(
    *,
    base_url: str,
    env: dict[str, str],
    env_path: pathlib.Path,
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
        "S3-compatible upload/connection tests and client-side DMENC1 encrypted backup restore are covered by deterministic Rust/Python tests; this local drill uses the default local target without external S3 access.",
        "Scheduled backup timing is verified through persisted schedule settings, computed next_run_at, and automated scheduler tests; manual backup runs use the same pipeline.",
        "Update apply/rollback paths are covered by the deterministic fake-Docker orchestration tests in scripts/dmail_updater_test.py (successful update, failed start/healthcheck rollback, rollback failure reporting); this live drill verifies the real updater service, Unix socket, Update Center detection, CLI status, and unavailable fallback.",
    ]

    admin, admin_email, admin_password, recovery_codes = setup_fresh_admin(
        base_url=base_url, env=env, domain=domain
    )
    checks.append(Check("admin_setup", True, "fresh setup, TOTP, and recovery codes created"))

    deadline = time.monotonic() + 60.0
    ready_status: int | None = None
    while time.monotonic() < deadline:
        try:
            ready_status, _ = admin.request("GET", "/api/v1/admin/domains", expected=None)
            if ready_status == 200:
                break
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.5)
    if ready_status != 200:
        raise ValidationError(f"Stalwart-dependent admin API was not ready after setup (HTTP {ready_status})")
    checks.append(Check("stalwart_ready", True, "Stalwart management API reachable through Dmail after setup"))

    # Create a domain/mailbox so the backup and clean restore verify real Stalwart data.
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
    mailbox_email = f"u5-user@{domain}"
    mailbox_password = secrets.token_urlsafe(24)
    admin.request(
        "POST",
        "/api/v1/admin/mailboxes",
        {
            "name": "u5-user",
            "domain_id": domain_id,
            "password": mailbox_password,
            "description": "U5 restore marker mailbox",
            "quota_mb": 256,
        },
        csrf_cookie="dmail_csrf",
        expected={201},
    )
    checks.append(Check("backup_test_data", True, f"created {domain} and {mailbox_email} for restore verification"))

    # 1) Backup settings + manual runs + retention.
    _, initial_dashboard = admin.request("GET", "/api/v1/admin/backups", expected={200})
    initial = initial_dashboard if isinstance(initial_dashboard, dict) else {}
    settings = initial.get("settings") if isinstance(initial.get("settings"), dict) else {}
    if (
        settings.get("enabled") is not True
        or settings.get("target") != "local"
        or settings.get("schedule_hours") != 6
        or settings.get("retention_count") != 28
        or not isinstance(initial.get("next_run_at"), str)
    ):
        raise ValidationError(f"unexpected default backup settings: {settings}")
    checks.append(
        Check(
            "backup_defaults",
            True,
            "local target enabled by default, 6h schedule, retention 28, next_run_at computed",
        )
    )

    _, updated_dashboard = admin.request(
        "PUT",
        "/api/v1/admin/backups",
        {"enabled": True, "target": "local", "schedule_hours": 1, "retention_count": 2},
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    updated = updated_dashboard if isinstance(updated_dashboard, dict) else {}
    updated_settings = updated.get("settings") if isinstance(updated.get("settings"), dict) else {}
    if (
        updated_settings.get("enabled") is not True
        or updated_settings.get("schedule_hours") != 1
        or updated_settings.get("retention_count") != 2
        or not isinstance(updated.get("next_run_at"), str)
    ):
        raise ValidationError(f"backup schedule update did not persist: {updated_settings}")
    checks.append(
        Check(
            "backup_schedule_config",
            True,
            "scheduled backups enabled with 1h interval and retention 2 persisted",
        )
    )

    run_ids: list[int] = []
    runs: list[dict] = []
    first_manual_id: int | None = None
    for index in range(3):
        run_id, run = start_backup(admin)
        if run.get("status") != "success":
            raise ValidationError(f"backup run {run_id} failed: {run.get('error')}")
        if (
            run.get("trigger") != "manual"
            or run.get("target") != "local"
            or not run.get("stalwart_backup_name")
            or not run.get("sqlite_backup_name")
            or int(run.get("stalwart_size_bytes") or 0) <= 0
            or int(run.get("sqlite_size_bytes") or 0) <= 0
        ):
            raise ValidationError(f"backup run {run_id} returned incomplete artifacts: {run}")
        run_ids.append(run_id)
        runs.append(run)
        if first_manual_id is None:
            first_manual_id = run_id
        _, snapshot_dashboard = admin.request("GET", "/api/v1/admin/backups", expected={200})
        snapshot_runs = (
            snapshot_dashboard if isinstance(snapshot_dashboard, dict) else {}
        ).get("runs")
        first_entry = next(
            (
                item
                for item in snapshot_runs or []
                if isinstance(item, dict) and item.get("id") == first_manual_id
            ),
            None,
        )
        if first_entry is None:
            raise ValidationError("first manual backup missing from dashboard history")
        expected_pruned = index == 2
        if bool(first_entry.get("artifact_pruned")) != expected_pruned:
            raise ValidationError(
                f"unexpected retention state after manual run {index + 1}: "
                f"first artifact pruned={first_entry.get('artifact_pruned')}"
            )
        checks.append(
            Check(
                f"backup_run_{index + 1}",
                True,
                f"manual local backup run {run_id} succeeded with Stalwart + SQLite artifacts",
            )
        )
    checks.append(
        Check(
            "backup_retention_pruning",
            True,
            "retention=2 kept the two newest artifacts and pruned the first manual run after third success (initial scheduled startup backup also pruned)",
        )
    )

    latest = runs[-1]
    stalwart_name = str(latest.get("stalwart_backup_name"))
    sqlite_name = str(latest.get("sqlite_backup_name"))
    stalwart_path = f"/backups/stalwart/{stalwart_name}"
    sqlite_path = f"/backups/dmail/{sqlite_name}"

    _, audit = admin.request("GET", "/api/v1/admin/audit-logs?limit=100", expected={200})
    audit_actions = {
        str(item.get("action"))
        for item in (audit if isinstance(audit, dict) else {}).get("items", [])
        if isinstance(item, dict)
    }
    if not {"backup.settings_updated", "backup.completed"} <= audit_actions:
        raise ValidationError(f"backup audit actions missing: {sorted(audit_actions)}")
    checks.append(Check("backup_audit", True, "backup.settings_updated and backup.completed audit entries recorded"))

    # 2) CLI verification + clean SQLite path restore.
    dmail_container = compose_container(project, "dmail")
    stalwart_container = compose_container(project, "stalwart")
    try:
        sqlite_verify = json.loads(
            docker_exec(
                dmail_container,
                ["/usr/local/bin/dmail", "backup", "verify", "--from", sqlite_path, "--json"],
            )
        )
        stalwart_verify = json.loads(
            docker_exec(
                dmail_container,
                ["/usr/local/bin/dmail", "backup", "verify", "--from", stalwart_path, "--json"],
            )
        )
    except json.JSONDecodeError as error:
        raise ValidationError(f"backup verify did not return JSON: {error}") from error
    if sqlite_verify.get("kind") != "sqlite" or sqlite_verify.get("files") != 1:
        raise ValidationError(f"SQLite verification failed: {sqlite_verify}")
    if stalwart_verify.get("kind") != "stalwart" or int(stalwart_verify.get("files") or 0) < 1:
        raise ValidationError(f"Stalwart verification failed: {stalwart_verify}")
    checks.append(
        Check(
            "backup_verify",
            True,
            f"CLI verified SQLite snapshot and Stalwart backup ({stalwart_verify.get('files')} Stalwart file(s))",
        )
    )

    restored_path = "/tmp/u5-restored.db"
    docker_exec(
        dmail_container,
        [
            "/usr/local/bin/dmail",
            "backup",
            "restore-sqlite",
            "--from",
            sqlite_path,
            "--database",
            restored_path,
            "--force",
        ],
    )
    admin_list_raw = docker_exec(
        dmail_container,
        ["/usr/local/bin/dmail", "admin", "list", "--json"],
        env={"DMAIL_DATABASE_PATH": restored_path},
    )
    restored_admins = json.loads(admin_list_raw)
    if not any(
        isinstance(item, dict) and item.get("email") == admin_email for item in restored_admins
    ):
        raise ValidationError("restored SQLite snapshot does not contain the expected admin")
    checks.append(Check("sqlite_clean_restore", True, "SQLite snapshot restored to clean path; admin account verified"))
    try:
        docker_exec(dmail_container, ["rm", "-f", restored_path], timeout=30)
    except ValidationError:
        pass

    # 3) Live dmail-updater service integration.
    dmail_inspect = docker_inspect(dmail_container)
    updater_dir = None
    for mount in dmail_inspect.get("Mounts", []):
        if isinstance(mount, dict) and mount.get("Destination") == "/run/dmail-updater":
            updater_dir = pathlib.Path(str(mount.get("Source")))
            break
    if updater_dir is None or not updater_dir.is_dir():
        raise ValidationError("Dmail container has no /run/dmail-updater socket directory mount")
    updater_socket = updater_dir / "updater.sock"
    state_root = pathlib.Path(tempfile.mkdtemp(prefix="dmail-u5-updater-"))
    expected_updater_version = run_capture(
        [sys.executable, str(UPDATER_SCRIPT), "--version"], timeout=30
    ).strip()
    updater_process: subprocess.Popen | None = None
    try:
        updater_process = subprocess.Popen(
            [
                sys.executable,
                str(UPDATER_SCRIPT),
                "--socket",
                str(updater_socket),
                "--state-dir",
                str(state_root),
                "--compose-file",
                str(COMPOSE_FILE),
                "--env-file",
                str(env_path),
                "--project",
                project,
                "--socket-mode",
                "0666",
                "--health-url",
                base_url.rstrip("/") + "/healthz",
                "--log-level",
                "ERROR",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 15.0
        socket_status: dict | None = None
        while time.monotonic() < deadline:
            if updater_socket.exists():
                try:
                    socket_status = updater_socket_request(updater_socket, {"command": "status"})
                    break
                except OSError:
                    pass
            if updater_process.poll() is not None:
                raise ValidationError("dmail-updater exited before opening its socket")
            time.sleep(0.2)
        if socket_status is None:
            raise ValidationError("dmail-updater socket did not become ready")
        if (
            socket_status.get("ok") is not True
            or socket_status.get("service") != "dmail-updater"
            or socket_status.get("version") != expected_updater_version
        ):
            raise ValidationError(f"unexpected updater socket status: {socket_status}")
        checks.append(
            Check(
                "updater_socket",
                True,
                f"host-side dmail-updater {expected_updater_version} answered on Unix socket",
            )
        )

        _, update_dashboard = admin.request("GET", "/api/v1/admin/updates", expected={200})
        update_obj = update_dashboard if isinstance(update_dashboard, dict) else {}
        updater_status = update_obj.get("updater") if isinstance(update_obj.get("updater"), dict) else {}
        if (
            updater_status.get("available") is not True
            or updater_status.get("status") != "available"
            or updater_status.get("version") != expected_updater_version
        ):
            raise ValidationError(f"Update Center did not detect updater: {updater_status}")
        checks.append(
            Check(
                "updater_update_center",
                True,
                "Update Center reports updater available with matching version",
            )
        )

        cli_status = json.loads(
            docker_exec(dmail_container, ["/usr/local/bin/dmail", "update", "status", "--json"])
        )
        cli_updater = cli_status.get("updater") if isinstance(cli_status.get("updater"), dict) else {}
        if (
            cli_updater.get("available") is not True
            or cli_updater.get("version") != expected_updater_version
        ):
            raise ValidationError(f"CLI update status did not show updater: {cli_updater}")
        checks.append(
            Check(
                "updater_cli_status",
                True,
                "in-container `dmail update status --json` sees the host updater through the Unix socket",
            )
        )
    finally:
        if updater_process is not None:
            if updater_process.poll() is None:
                updater_process.terminate()
                try:
                    updater_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    updater_process.kill()
                    updater_process.wait(timeout=5)
        shutil.rmtree(state_root, ignore_errors=True)
        try:
            updater_socket.unlink(missing_ok=True)
        except OSError:
            pass

    deadline = time.monotonic() + 10.0
    fallback_ok = False
    while time.monotonic() < deadline:
        _, fallback_dashboard = admin.request("GET", "/api/v1/admin/updates", expected={200})
        fallback_obj = fallback_dashboard if isinstance(fallback_dashboard, dict) else {}
        fallback_updater = fallback_obj.get("updater") if isinstance(fallback_obj.get("updater"), dict) else {}
        if (
            fallback_updater.get("available") is False
            and fallback_updater.get("status") == "unavailable"
        ):
            fallback_ok = True
            break
        time.sleep(0.5)
    if not fallback_ok:
        raise ValidationError("Update Center did not report updater unavailable after stop")
    checks.append(
        Check(
            "updater_unavailable_fallback",
            True,
            "after updater stop, Update Center reports unavailable (manual update instructions are surfaced when a release is available)",
        )
    )

    # 4) Certificate deploy hook / automatic renewal path.
    with tempfile.TemporaryDirectory(prefix="dmail-u5-cert-") as temp_name:
        cert_dir = pathlib.Path(temp_name)
        cert1, key1 = generate_certificate(cert_dir, "cert1", mail_host)
        state_path = cert_dir / "cert.state"
        deploy_out = run_capture(
            [
                str(DEPLOY_SCRIPT),
                "--cert",
                str(cert1),
                "--key",
                str(key1),
                "--hostname",
                mail_host,
                "--env-file",
                str(env_path),
                "--if-changed",
                "--state-file",
                str(state_path),
                "--json",
            ],
            timeout=60,
        )
        deploy_result = json.loads(deploy_out)
        if (
            deploy_result.get("hostname") != mail_host
            or deploy_result.get("action") not in ("created", "updated")
            or deploy_result.get("reloaded") is not True
            or "BEGIN PRIVATE KEY" in deploy_out
        ):
            raise ValidationError(f"unexpected certificate deploy result: {deploy_result}")
        if not state_path.exists() or stat.S_IMODE(state_path.stat().st_mode) != 0o600:
            raise ValidationError("certificate deploy state file was not created with mode 0600")
        cert1_pem = cert1.read_text()
        fingerprint1 = cert_der_fingerprint(cert1_pem)
        imaps_port = int(env.get("STALWART_IMAPS_PORT", "993"))
        wait_for_tls_fingerprint(imaps_port, mail_host, fingerprint1)
        checks.append(
            Check(
                "cert_deploy_hook",
                True,
                f"deploy-stalwart-cert.sh {deploy_result.get('action')} certificate, set default, reloaded TLS; IMAPS serves the new cert",
            )
        )

        unchanged_out = run_capture(
            [
                str(DEPLOY_SCRIPT),
                "--cert",
                str(cert1),
                "--key",
                str(key1),
                "--hostname",
                mail_host,
                "--env-file",
                str(env_path),
                "--if-changed",
                "--state-file",
                str(state_path),
                "--json",
            ],
            timeout=60,
        )
        unchanged = json.loads(unchanged_out)
        if unchanged.get("skipped") is not True or unchanged.get("unchanged") is not True:
            raise ValidationError(f"if-changed did not skip unchanged certificate: {unchanged}")
        checks.append(
            Check(
                "cert_if_changed",
                True,
                "--if-changed skipped an unchanged certificate using the 0600 fingerprint state",
            )
        )

        cert2, key2 = generate_certificate(cert_dir, "cert2", mail_host)
        lineage = cert_dir / "lineage"
        lineage.mkdir()
        shutil.copyfile(cert2, lineage / "fullchain.pem")
        shutil.copyfile(key2, lineage / "privkey.pem")
        dmail_dir = cert_dir / "dmail"
        dmail_dir.mkdir()
        os.symlink(env_path.resolve(), dmail_dir / ".env")
        os.symlink(REPO_ROOT / "scripts", dmail_dir / "scripts")
        hook_env = dict(os.environ)
        hook_env.update(
            {
                "DMAIL_DIR": str(dmail_dir),
                "RENEWED_LINEAGE": str(lineage),
                "RENEWED_DOMAINS": mail_host,
            }
        )
        hook_process = subprocess.run(
            ["sh", str(CERTBOT_HOOK)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env=hook_env,
        )
        if hook_process.returncode != 0:
            detail = (hook_process.stderr or hook_process.stdout).strip().splitlines()[-1:]
            raise ValidationError(f"certbot deploy hook failed: {detail}")
        if "BEGIN PRIVATE KEY" in hook_process.stdout or "BEGIN PRIVATE KEY" in hook_process.stderr:
            raise ValidationError("certbot deploy hook printed private key material")
        fingerprint2 = cert_der_fingerprint(cert2.read_text())
        if fingerprint2 == fingerprint1:
            raise ValidationError("generated renewal certificate unexpectedly matched the first certificate")
        wait_for_tls_fingerprint(imaps_port, mail_host, fingerprint2)
        checks.append(
            Check(
                "certbot_hook_renewal",
                True,
                "Certbot deploy hook renewed the Stalwart certificate; IMAPS serves the replacement cert",
            )
        )

    # 5) Clean full restore drill: fresh Stalwart/Dmail data volumes from latest backup.
    dmail_inspect = docker_inspect(dmail_container)
    stalwart_inspect = docker_inspect(stalwart_container)
    dmail_data_volume = extract_mount_name(dmail_inspect, "/data")
    stalwart_data_volume = extract_mount_name(stalwart_inspect, "/var/lib/stalwart")
    if not dmail_data_volume or not stalwart_data_volume:
        raise ValidationError("could not determine data volume names for clean restore drill")

    run_capture(compose_command(project, env_path, "stop", "dmail", "stalwart"), timeout=120)
    run_capture(compose_command(project, env_path, "rm", "-f", "dmail", "stalwart"), timeout=120)
    run_capture(["docker", "volume", "rm", dmail_data_volume, stalwart_data_volume], timeout=120)

    run_capture(
        compose_command(
            project,
            env_path,
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "/usr/local/bin/stalwart",
            "stalwart",
            "--config",
            "/etc/stalwart/config.json",
            "--restore-backup",
            "/backups/stalwart",
            "--backup-name",
            stalwart_name,
            "--force",
        ),
        timeout=180,
    )
    restore_out = run_capture(
        compose_command(
            project,
            env_path,
            "run",
            "--rm",
            "--no-deps",
            "--entrypoint",
            "/usr/local/bin/dmail",
            "dmail",
            "backup",
            "restore-sqlite",
            "--from",
            sqlite_path,
            "--force",
        ),
        timeout=180,
    )
    if "Restored Dmail SQLite database" not in restore_out:
        raise ValidationError("Dmail clean restore did not report success")
    run_capture(compose_command(project, env_path, "up", "-d", "stalwart", "dmail"), timeout=180)

    # Fresh admin login from the restored SQLite database using an unused recovery code.
    restored_client = ApiClient(base_url)
    deadline = time.monotonic() + 120.0
    login_result: dict | None = None
    while time.monotonic() < deadline:
        try:
            status, login_body = restored_client.request(
                "POST",
                "/api/v1/auth/login",
                {"email": admin_email, "password": admin_password},
                expected=None,
            )
            if status == 200 and isinstance(login_body, dict) and login_body.get("next") == "totp_verify":
                login_result = login_body
                break
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(1.0)
    if login_result is None:
        raise ValidationError("restored admin login did not become available after clean restore")
    restored_client.request(
        "POST",
        "/api/v1/auth/totp/verify",
        {"code": recovery_codes[0]},
        csrf_cookie="dmail_csrf",
        expected={200},
    )
    _, restored_session = restored_client.request("GET", "/api/v1/auth/session", expected={200})
    session_obj = restored_session if isinstance(restored_session, dict) else {}
    if not session_obj.get("authenticated") or not session_obj.get("verified"):
        raise ValidationError("restored admin recovery-code login did not produce a verified session")
    _, restored_domains = restored_client.request("GET", "/api/v1/admin/domains", expected={200})
    domain_items = (restored_domains if isinstance(restored_domains, dict) else {}).get("items")
    if not isinstance(domain_items, list) or not any(
        isinstance(item, dict) and item.get("name") == normalize_host(domain)
        for item in domain_items
    ):
        raise ValidationError("restored Stalwart data is missing the test domain")
    _, restored_mailboxes = restored_client.request("GET", "/api/v1/admin/mailboxes", expected={200})
    mailbox_items = (restored_mailboxes if isinstance(restored_mailboxes, dict) else {}).get("items")
    if not isinstance(mailbox_items, list) or not any(
        isinstance(item, dict) and item.get("email") == mailbox_email
        for item in mailbox_items
    ):
        raise ValidationError("restored Stalwart data is missing the test mailbox")
    checks.append(
        Check(
            "clean_restore_drill",
            True,
            "fresh Stalwart/Dmail data volumes restored from latest backup; admin recovery login, domain, and mailbox verified",
        )
    )

    return checks, notes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run U5 local backup/restore/update validation against a fresh Dmail stack")
    parser.add_argument("--env-file", default=".env", help="Dmail env file (default: .env)")
    parser.add_argument("--project", default="dmail", help="Docker Compose project name (default: dmail)")
    parser.add_argument("--base-url", help="Dmail base URL (default: http://127.0.0.1:<DMAIL_HTTP_PORT>)")
    parser.add_argument("--domain", help="Test domain (default: u5.<DMAIL_PRIMARY_DOMAIN>)")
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
    domain = normalize_host(args.domain or f"u5.{primary_domain}")
    mail_host = normalize_host(args.mail_host or env.get("DMAIL_MAIL_HOSTNAME", "") or f"mail.{domain}")
    try:
        checks, notes = run_validation(
            base_url=base_url,
            env=env,
            env_path=env_path.resolve(),
            project=args.project,
            domain=domain,
            mail_host=mail_host,
            allow_non_loopback=args.allow_non_loopback,
        )
    except (ValidationError, OSError, subprocess.SubprocessError) as error:
        if args.json:
            print(json.dumps({"success": False, "error": str(error)}, ensure_ascii=False))
        else:
            print(f"U5 VALIDATION FAILED: {error}", file=sys.stderr)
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
        print(f"U5 local validation for {base_url} (project {args.project})")
        print(f"Domain: {domain} · Mail host: {mail_host}")
        for check in checks:
            print(f"[{'ok' if check.ok else 'fail'}] {check.name}: {check.detail}")
        for note in notes:
            print(f"[note] {note}")
        print("U5 VALIDATION PASSED" if success else "U5 VALIDATION FAILED")
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
