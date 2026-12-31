#!/usr/bin/env python3
"""Host-side dmail-updater service for verified Dmail updates.

This process is the only component allowed to talk to Docker Engine for update
operations. The Dmail web container speaks to it over a narrow Unix socket and
never mounts the Docker socket. Every apply request is independently verified
against the official GitHub release manifest, checksum, Ed25519 signature,
image digest, and compatibility rules before any file or container is changed.

Sequence on apply:
  1. Re-verify the official stable release and signed manifest.
  2. Back up Dmail SQLite, .env, and the Stalwart config.
  3. Pull the pinned image digest.
  4. Set DMAIL_IMAGE in .env and recreate the Dmail container.
  5. Poll /healthz until the running version matches the target.
If any step after changing .env fails, the updater restores DMAIL_IMAGE and the
SQLite snapshot, recreates the previous container, and verifies its health.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

UPDATER_VERSION = "0.4.0-alpha.32"
UPDATER_PROTOCOL_VERSION = 1
OFFICIAL_REPOSITORY = "danar112/Dmail-mail-server"
OFFICIAL_IMAGE = "ghcr.io/danar112/dmail-mail-server"
OFFICIAL_STALWART_IMAGE = "stalwartlabs/stalwart:v1.3.2"
DEFAULT_GITHUB_API_BASE = "https://api.github.com"
DEFAULT_PUBLIC_KEY_HEX = (
    "aacef9351e16cb937435fb0789908013960ce4b740fca2afdab3182ba900dd64"
)
SUPPORTED_STALWART_VERSION = "1.3.2"
COMPOSE_SCHEMA_VERSION = 1
RELEASE_MANIFEST_SCHEMA_VERSION = 1
DEFAULT_SOCKET = "/run/dmail-updater/updater.sock"
DEFAULT_STATE_DIR = "/var/lib/dmail-updater"
DEFAULT_PROJECT = "dmail"
MAX_REQUEST_LINE = 64 * 1024
MAX_RESPONSE_LINE = 64 * 1024
MAX_RELEASE_JSON = 1024 * 1024
MAX_MANIFEST = 64 * 1024
MAX_CHECKSUM = 512
MAX_SIGNATURE = 1024
HTTP_TIMEOUT = 15.0
RESULT_HISTORY_LIMIT = 100
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/:@-]+$")
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def log(message: str) -> None:
    logging.info("%s", message)


def sanitize_error(value: Any, max_chars: int = 500) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    text = "".join(char if not (ord(char) < 32 and char not in "\t") else " " for char in text)
    text = " ".join(text.split())
    if len(text) > max_chars:
        return text[:max_chars] + "…"
    return text


class UpdaterError(RuntimeError):
    """A safe, user-presentable update failure."""


class SemVer:
    def __init__(self, major: int, minor: int, patch: int, prerelease: list[str]) -> None:
        self.major = major
        self.minor = minor
        self.patch = patch
        self.prerelease = prerelease

    @classmethod
    def parse(cls, value: str) -> "SemVer":
        match = _SEMVER_RE.match(value.strip())
        if not match:
            raise UpdaterError(f"Invalid semantic version `{value}`.")
        prerelease_raw = match.group(4)
        prerelease = prerelease_raw.split(".") if prerelease_raw else []
        for part in prerelease:
            if part.isdigit() and len(part) > 1 and part.startswith("0"):
                raise UpdaterError(f"Invalid semantic version prerelease `{value}`.")
        if match.group(5):
            for part in match.group(5).split("."):
                if not part:
                    raise UpdaterError(f"Invalid semantic version build metadata `{value}`.")
        return cls(
            int(match.group(1)),
            int(match.group(2)),
            int(match.group(3)),
            prerelease,
        )

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            base += "-" + ".".join(self.prerelease)
        return base

    def _cmp(self, other: "SemVer") -> int:
        for left, right in (
            (self.major, other.major),
            (self.minor, other.minor),
            (self.patch, other.patch),
        ):
            if left != right:
                return -1 if left < right else 1
        if not self.prerelease and not other.prerelease:
            return 0
        if not self.prerelease:
            return 1
        if not other.prerelease:
            return -1
        for left, right in zip(self.prerelease, other.prerelease):
            if left == right:
                continue
            left_numeric = left.isdigit()
            right_numeric = right.isdigit()
            if left_numeric and right_numeric:
                return -1 if int(left) < int(right) else 1
            if left_numeric != right_numeric:
                return -1 if left_numeric else 1
            return -1 if left < right else 1
        if len(self.prerelease) == len(other.prerelease):
            return 0
        return -1 if len(self.prerelease) < len(other.prerelease) else 1

    def __lt__(self, other: "SemVer") -> bool:
        return self._cmp(other) < 0

    def __le__(self, other: "SemVer") -> bool:
        return self._cmp(other) <= 0

    def __gt__(self, other: "SemVer") -> bool:
        return self._cmp(other) > 0

    def __ge__(self, other: "SemVer") -> bool:
        return self._cmp(other) >= 0

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self._cmp(other) == 0


def parse_stable_tag(tag: str) -> SemVer | None:
    if not isinstance(tag, str) or not tag.startswith("v"):
        return None
    raw = tag[1:]
    if not re.match(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", raw):
        return None
    try:
        return SemVer.parse(raw)
    except UpdaterError:
        return None


def decode_hex_key(value: str) -> bytes:
    normalized = value.strip().lower()
    if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
        raise UpdaterError("Update verification public key must be 64 hex characters.")
    return bytes.fromhex(normalized)


def read_limited(response: Any, max_bytes: int) -> bytes:
    content_length = response.headers.get("Content-Length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                raise UpdaterError("HTTP response is too large.")
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UpdaterError("HTTP response is too large.")
        chunks.append(chunk)
    return b"".join(chunks)


def http_get(url: str, max_bytes: int, headers: dict[str, str] | None = None) -> bytes:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise UpdaterError("Refusing non-HTTP(S) URL.")
    if parsed.username or parsed.password:
        raise UpdaterError("Refusing URL with embedded credentials.")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": f"dmail-updater/{UPDATER_VERSION}", **(headers or {})},
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            status = getattr(response, "status", 200)
            if status < 200 or status >= 300:
                raise UpdaterError(f"HTTP request failed with status {status}.")
            return read_limited(response, max_bytes)
    except urllib.error.HTTPError as exc:
        raise UpdaterError(f"HTTP request failed with status {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UpdaterError(f"HTTP request failed: {sanitize_error(reason, 180)}") from None


def fetch_health(health_url: str, timeout: float = 5.0) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    request = urllib.request.Request(health_url, headers={"Accept": "application/json"})
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200:
                raise UpdaterError(f"Dmail /healthz returned HTTP {response.status}.")
            payload = json.loads(read_limited(response, 64 * 1024).decode("utf-8"))
    except UpdaterError:
        raise
    except urllib.error.HTTPError as exc:
        raise UpdaterError(f"Dmail /healthz returned HTTP {exc.code}.") from None
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdaterError(f"Dmail /healthz failed: {sanitize_error(exc, 180)}") from None
    if not isinstance(payload, dict) or payload.get("status") != "ok" or payload.get("service") != "dmail":
        raise UpdaterError("Dmail /healthz returned an unexpected response.")
    version = payload.get("version")
    if not isinstance(version, str) or not version.strip():
        raise UpdaterError("Dmail /healthz did not report a version.")
    return payload


def parse_env_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return value


def read_env_value(env_file: Path, key: str) -> str | None:
    prefix = re.compile(rf"^\s*(?:export\s+)?{re.escape(key)}\s*=(.*)$")
    try:
        lines = env_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        match = prefix.match(line)
        if match:
            return parse_env_value(match.group(1))
    return None


def set_env_value(env_file: Path, key: str, value: str | None) -> None:
    if not env_file.exists():
        raise UpdaterError(f"Environment file {env_file} does not exist.")
    original_stat = env_file.stat()
    original_mode = stat.S_IMODE(original_stat.st_mode)
    lines = env_file.read_text(encoding="utf-8").splitlines(keepends=True)
    pattern = re.compile(rf"^\s*(?:export\s+)?{re.escape(key)}\s*=")
    output: list[str] = []
    replaced = False
    for line in lines:
        if pattern.match(line):
            if not replaced and value is not None:
                output.append(f"{key}={value}\n")
                replaced = True
            continue
        output.append(line)
    if value is not None and not replaced:
        if output and not output[-1].endswith("\n"):
            output[-1] += "\n"
        output.append(f"{key}={value}\n")
    temp_path = env_file.with_name(f".{env_file.name}.dmail-updater.tmp")
    try:
        with open(temp_path, "w", encoding="utf-8") as handle:
            handle.writelines(output)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, original_mode)
        try:
            os.chown(temp_path, original_stat.st_uid, original_stat.st_gid)
        except PermissionError:
            pass
        os.replace(temp_path, env_file)
    except OSError as exc:
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise UpdaterError(f"Could not update {env_file}: {sanitize_error(exc, 180)}") from None


def validate_manifest_shape(manifest: dict[str, Any]) -> None:
    expected_keys = {
        "schema_version",
        "product",
        "version",
        "tag",
        "commit",
        "image",
        "image_digest",
        "min_updater_version",
        "compose_schema",
        "stalwart",
        "auto_update_safe",
        "migration_reversible",
    }
    if set(manifest.keys()) != expected_keys:
        raise UpdaterError("Release manifest has unexpected or missing fields.")
    if manifest["schema_version"] != RELEASE_MANIFEST_SCHEMA_VERSION:
        raise UpdaterError("Release manifest schema is not supported.")
    if manifest["product"] != "dmail":
        raise UpdaterError("Release manifest is not for Dmail.")
    if not isinstance(manifest["version"], str) or not isinstance(manifest["tag"], str):
        raise UpdaterError("Release manifest version/tag is invalid.")
    parse_semver_required(manifest["version"])
    if manifest["tag"] != f"v{manifest['version']}":
        raise UpdaterError("Release manifest version and tag do not match.")
    if not isinstance(manifest["commit"], str) or not _COMMIT_RE.match(manifest["commit"]):
        raise UpdaterError("Release manifest has an invalid commit SHA.")
    image = manifest["image"]
    if (
        not isinstance(image, str)
        or not image
        or len(image) > 256
        or "@" in image
        or not _IMAGE_RE.match(image)
    ):
        raise UpdaterError("Release manifest has an invalid image reference.")
    if image != OFFICIAL_IMAGE:
        raise UpdaterError("Release manifest image must be the official Dmail image.")
    if not isinstance(manifest["image_digest"], str) or not _SHA256_RE.match(
        manifest["image_digest"]
    ):
        raise UpdaterError("Release manifest has an invalid image digest.")
    if not isinstance(manifest["min_updater_version"], str):
        raise UpdaterError("Release manifest has an invalid minimum updater version.")
    parse_semver_required(manifest["min_updater_version"])
    if manifest["compose_schema"] != COMPOSE_SCHEMA_VERSION:
        raise UpdaterError("Release manifest requires an unsupported Compose schema.")
    if not isinstance(manifest["auto_update_safe"], bool) or not isinstance(
        manifest["migration_reversible"], bool
    ):
        raise UpdaterError("Release manifest safety flags must be booleans.")
    stalwart = manifest["stalwart"]
    if not isinstance(stalwart, dict) or set(stalwart.keys()) != {"version", "image", "digest"}:
        raise UpdaterError("Release manifest Stalwart compatibility is invalid.")
    if not isinstance(stalwart["version"], str) or not stalwart["version"].strip():
        raise UpdaterError("Release manifest has an invalid Stalwart version.")
    if (
        not isinstance(stalwart["image"], str)
        or not stalwart["image"]
        or len(stalwart["image"]) > 256
        or "@" in stalwart["image"]
        or not _IMAGE_RE.match(stalwart["image"])
    ):
        raise UpdaterError("Release manifest has an invalid Stalwart image.")
    if stalwart["image"] != OFFICIAL_STALWART_IMAGE:
        raise UpdaterError("Release manifest Stalwart image must be the supported image.")
    if not isinstance(stalwart["digest"], str) or not _SHA256_RE.match(stalwart["digest"]):
        raise UpdaterError("Release manifest has an invalid Stalwart digest.")


def parse_semver_required(value: str) -> SemVer:
    try:
        return SemVer.parse(value)
    except UpdaterError:
        raise UpdaterError(f"Invalid semantic version `{value}`.") from None


def verify_ed25519_signature(
    openssl_bin: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    work_dir: Path,
) -> None:
    spki = ED25519_SPKI_PREFIX + public_key
    pem_body = base64.b64encode(spki).decode("ascii")
    pem_lines = "\n".join(pem_body[i : i + 64] for i in range(0, len(pem_body), 64))
    public_pem = f"-----BEGIN PUBLIC KEY-----\n{pem_lines}\n-----END PUBLIC KEY-----\n"
    pub_path = work_dir / "update-public-key.pem"
    msg_path = work_dir / "manifest.json"
    sig_path = work_dir / "manifest.sig"
    pub_path.write_text(public_pem, encoding="ascii")
    msg_path.write_bytes(message)
    sig_path.write_bytes(signature)
    try:
        completed = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpdaterError(f"Could not run OpenSSL signature verification: {sanitize_error(exc, 180)}") from None
    if completed.returncode != 0:
        raise UpdaterError("Release manifest signature is invalid.")


class UpdaterService:
    def __init__(self, config: argparse.Namespace) -> None:
        self.socket_path = Path(config.socket)
        self.state_dir = Path(config.state_dir)
        self.compose_file = Path(config.compose_file)
        self.env_file = Path(config.env_file)
        self.project = config.project
        self.docker_bin = config.docker_bin
        self.openssl_bin = config.openssl_bin
        self.github_api_base = config.github_api_base.rstrip("/")
        self.public_key = decode_hex_key(config.public_key_hex)
        self.health_timeout = float(config.health_timeout)
        self.health_interval = float(config.health_interval)
        self.backup_retention = max(1, int(config.backup_retention))
        self.socket_mode = int(config.socket_mode, 8)
        self.socket_uid = config.socket_uid
        self.socket_gid = config.socket_gid
        self.health_url = config.health_url
        self.state_lock = threading.RLock()
        self.service_lock = threading.Lock()
        self.state: dict[str, Any] = {"active_run": None, "results": {}}
        self.state_file = self.state_dir / "state.json"
        self.backups_dir = self.state_dir / "backups"
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            payload = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            log("Could not read updater state; starting with empty state.")
            return
        if not isinstance(payload, dict):
            return
        results = payload.get("results")
        active = payload.get("active_run")
        self.state["results"] = results if isinstance(results, dict) else {}
        if isinstance(active, dict) and isinstance(active.get("run_id"), int):
            # A previous updater process stopped mid-update. Record a failed
            # result so Dmail can reconcile it instead of waiting forever.
            run_id = active["run_id"]
            result = {
                "run_id": run_id,
                "status": "failed",
                "finished_at": utc_now(),
                "duration_ms": None,
                "rollback_attempted": False,
                "rollback_succeeded": None,
                "error": "dmail-updater restarted before the update completed; check the host state manually.",
            }
            self.state["results"][str(run_id)] = result
            self.state["active_run"] = None
            self._prune_results()
            self._save_state()
        else:
            self.state["active_run"] = None

    def _save_state(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        temp_path = self.state_dir / ".state.json.tmp"
        payload = {
            "version": 1,
            "updated_at": utc_now(),
            "active_run": self.state.get("active_run"),
            "results": self.state.get("results", {}),
        }
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, self.state_file)

    def _prune_results(self) -> None:
        results = self.state.get("results", {})
        if not isinstance(results, dict) or len(results) <= RESULT_HISTORY_LIMIT:
            return
        ordered = sorted(
            results.items(),
            key=lambda item: (
                item[1].get("finished_at", "") if isinstance(item[1], dict) else "",
                item[0],
            ),
        )
        keep = ordered[-RESULT_HISTORY_LIMIT:]
        self.state["results"] = dict(keep)

    def status_response(self) -> dict[str, Any]:
        with self.state_lock:
            active = self.state.get("active_run")
            return {
                "ok": True,
                "service": "dmail-updater",
                "protocol": UPDATER_PROTOCOL_VERSION,
                "version": UPDATER_VERSION,
                "busy": active is not None,
                "active_run": active,
            }

    def run_status_response(self, run_id: int) -> dict[str, Any]:
        with self.state_lock:
            result = self.state.get("results", {}).get(str(run_id))
        if not isinstance(result, dict):
            return {"ok": True, "found": False, "run": None}
        return {"ok": True, "found": True, "run": result}

    def handle_apply(self, request: dict[str, Any]) -> dict[str, Any]:
        try:
            clean = validate_apply_request(request)
        except UpdaterError as exc:
            return {"ok": False, "accepted": False, "message": str(exc)}
        with self.service_lock:
            with self.state_lock:
                if self.state.get("active_run") is not None:
                    return {
                        "ok": False,
                        "accepted": False,
                        "message": "Another update is already running.",
                    }
                self.state["active_run"] = {
                    "run_id": clean["run_id"],
                    "version": clean["version"],
                    "tag": clean["tag"],
                    "started_at": utc_now(),
                }
                self._save_state()
            worker = threading.Thread(
                target=self._run_update_safely,
                args=(clean,),
                name=f"dmail-update-{clean['run_id']}",
                daemon=True,
            )
            worker.start()
        return {"ok": True, "accepted": True, "run_id": clean["run_id"]}

    def _run_update_safely(self, request: dict[str, Any]) -> None:
        run_id = request["run_id"]
        started = time.monotonic()
        result: dict[str, Any] = {
            "run_id": run_id,
            "status": "failed",
            "finished_at": None,
            "duration_ms": None,
            "rollback_attempted": False,
            "rollback_succeeded": None,
            "error": None,
        }
        try:
            self._execute_update(request, result)
        except Exception as exc:  # noqa: BLE001 - record all failures safely
            message = exc if isinstance(exc, UpdaterError) else sanitize_error(exc, 500)
            result["status"] = "failed"
            result["error"] = sanitize_error(message, 800)
            log(f"update run {run_id} failed: {result['error']}")
        finally:
            result["finished_at"] = utc_now()
            result["duration_ms"] = int((time.monotonic() - started) * 1000)
            with self.state_lock:
                self.state.setdefault("results", {})[str(run_id)] = result
                self.state["active_run"] = None
                self._prune_results()
                try:
                    self._save_state()
                except OSError as exc:
                    log(f"could not persist updater state: {sanitize_error(exc, 180)}")

    def _effective_health_url(self) -> str:
        if self.health_url:
            return self.health_url
        port = read_env_value(self.env_file, "DMAIL_HTTP_PORT") or "8080"
        if not port.isdigit():
            port = "8080"
        return f"http://127.0.0.1:{port}/healthz"

    def _compose(self, *args: str, timeout: float = 120.0, check: bool = True) -> subprocess.CompletedProcess[str]:
        command = [
            self.docker_bin,
            "compose",
            "-p",
            self.project,
            "--env-file",
            str(self.env_file),
            "-f",
            str(self.compose_file),
            *args,
        ]
        return self._run_command(command, timeout=timeout, check=check)

    def _run_command(
        self,
        command: list[str],
        timeout: float = 120.0,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            raise UpdaterError(f"Command not found: {command[0]}") from None
        except subprocess.TimeoutExpired:
            raise UpdaterError(f"Command timed out after {int(timeout)}s: {command[0]}") from None
        if check and completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip() or f"exit status {completed.returncode}"
            last_line = detail.splitlines()[-1] if detail else "command failed"
            raise UpdaterError(f"{' '.join(command[:2])} failed: {sanitize_error(last_line, 240)}")
        return completed

    def _wait_for_health(self, expected_version: str, timeout: float) -> None:
        health_url = self._effective_health_url()
        deadline = time.monotonic() + timeout
        last_error = "no response"
        while time.monotonic() < deadline:
            try:
                payload = fetch_health(health_url)
                if payload.get("version") == expected_version:
                    return
                last_error = f"reported version {payload.get('version')}, expected {expected_version}"
            except UpdaterError as exc:
                last_error = str(exc)
            time.sleep(min(self.health_interval, max(0.05, deadline - time.monotonic())))
        raise UpdaterError(f"Dmail healthcheck did not reach version {expected_version}: {last_error}")

    def _verify_release(
        self, request: dict[str, Any], current_version: SemVer
    ) -> dict[str, Any]:
        version = parse_semver_required(request["version"])
        tag = request["tag"]
        if parse_stable_tag(tag) != version or tag != f"v{version}":
            raise UpdaterError("Requested release tag is not a stable vX.Y.Z tag.")
        if version <= current_version:
            raise UpdaterError("Refusing to downgrade or reinstall the current Dmail version.")
        if version.major != current_version.major:
            raise UpdaterError("Major version updates require manual installation.")
        release_url = (
            f"{self.github_api_base}/repos/{OFFICIAL_REPOSITORY}/releases/tags/"
            f"{urllib.parse.quote(tag, safe='')}"
        )
        release_bytes = http_get(
            release_url,
            MAX_RELEASE_JSON,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            release = json.loads(release_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise UpdaterError("GitHub release response was not valid JSON.") from None
        if not isinstance(release, dict):
            raise UpdaterError("GitHub release response was invalid.")
        if release.get("draft") is not False or release.get("prerelease") is not False:
            raise UpdaterError("Release is a draft or pre-release.")
        if release.get("tag_name") != tag:
            raise UpdaterError("GitHub release tag does not match the request.")
        assets: dict[str, str] = {}
        raw_assets = release.get("assets")
        if isinstance(raw_assets, list):
            for asset in raw_assets:
                if not isinstance(asset, dict):
                    continue
                name = asset.get("name")
                url = asset.get("browser_download_url") or asset.get("url")
                if isinstance(name, str) and isinstance(url, str):
                    assets[name] = url
        required_assets = ["release.json", "release.json.sha256", "release.json.sig"]
        for name in required_assets:
            if name not in assets:
                raise UpdaterError(f"Release asset {name} is missing.")
        manifest_bytes = http_get(assets["release.json"], MAX_MANIFEST)
        checksum_bytes = http_get(assets["release.json.sha256"], MAX_CHECKSUM)
        signature_bytes = http_get(assets["release.json.sig"], MAX_SIGNATURE)
        checksum_text = checksum_bytes.decode("utf-8", errors="replace").strip()
        expected_checksum = checksum_text.split()[0] if checksum_text else ""
        if len(expected_checksum) != 64 or any(
            char not in "0123456789abcdefABCDEF" for char in expected_checksum
        ):
            raise UpdaterError("Release checksum file is invalid.")
        actual_checksum = hashlib.sha256(manifest_bytes).hexdigest()
        if expected_checksum.lower() != actual_checksum:
            raise UpdaterError("Release manifest checksum does not match.")
        try:
            signature = base64.b64decode(
                signature_bytes.decode("ascii").strip().replace("\n", "").replace("\r", ""),
                validate=True,
            )
        except (UnicodeDecodeError, ValueError):
            raise UpdaterError("Release manifest signature is malformed.") from None
        if len(signature) != 64:
            raise UpdaterError("Release manifest signature is malformed.")
        with tempfile.TemporaryDirectory(prefix="verify-", dir=str(self.state_dir)) as temp_dir:
            verify_ed25519_signature(
                self.openssl_bin,
                self.public_key,
                manifest_bytes,
                signature,
                Path(temp_dir),
            )
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise UpdaterError("Release manifest is not valid JSON.") from None
        if not isinstance(manifest, dict):
            raise UpdaterError("Release manifest is not a JSON object.")
        validate_manifest_shape(manifest)
        if manifest["version"] != request["version"] or manifest["tag"] != request["tag"]:
            raise UpdaterError("Release manifest does not match the requested release.")
        if manifest["image"] != request["image"] or manifest["image_digest"] != request["image_digest"]:
            raise UpdaterError("Release manifest image/digest does not match the request.")
        if manifest["commit"] != request["commit"]:
            raise UpdaterError("Release manifest commit does not match the request.")
        if manifest["stalwart"]["version"] != SUPPORTED_STALWART_VERSION:
            raise UpdaterError("Release requires a Stalwart engine upgrade; perform it manually.")
        if not manifest["auto_update_safe"]:
            raise UpdaterError("Release is marked manual-only (auto_update_safe is false).")
        if not manifest["migration_reversible"]:
            raise UpdaterError("Release migrations cannot be rolled back automatically.")
        minimum_updater = parse_semver_required(manifest["min_updater_version"])
        if SemVer.parse(UPDATER_VERSION) < minimum_updater:
            raise UpdaterError(
                f"dmail-updater {UPDATER_VERSION} is older than required {minimum_updater}."
            )
        return {
            "version": manifest["version"],
            "tag": manifest["tag"],
            "image": manifest["image"],
            "image_digest": manifest["image_digest"],
            "commit": manifest["commit"],
            "manifest": manifest,
            "release_url": f"https://github.com/{OFFICIAL_REPOSITORY}/releases/tag/{tag}",
            "manifest_url": assets["release.json"],
            "checksum_url": assets["release.json.sha256"],
            "signature_url": assets["release.json.sig"],
        }

    def _create_backup(
        self, run_id: int, request: dict[str, Any], current_version: str, previous_image: str | None
    ) -> tuple[Path, Path]:
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.backups_dir, 0o700)
        except OSError:
            pass
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_dir = self.backups_dir / f"run-{run_id}-{stamp}"
        backup_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        env_backup = backup_dir / "dmail.env"
        try:
            shutil.copy2(self.env_file, env_backup)
            os.chmod(env_backup, 0o600)
        except OSError as exc:
            raise UpdaterError(f"Could not back up environment file: {sanitize_error(exc, 180)}") from None
        sqlite_backup = backup_dir / "dmail.sqlite"
        container_tmp = f"/tmp/dmail-pre-update-{run_id}-{int(time.time())}.db"
        try:
            self._compose(
                "exec",
                "-T",
                "dmail",
                "dmail",
                "backup",
                "snapshot-sqlite",
                "--output",
                container_tmp,
                timeout=120,
            )
            self._compose(
                "cp",
                f"dmail:{container_tmp}",
                str(sqlite_backup),
                timeout=120,
            )
            if not sqlite_backup.exists() or sqlite_backup.stat().st_size == 0:
                raise UpdaterError("Dmail SQLite backup was empty.")
            os.chmod(sqlite_backup, 0o600)
        finally:
            self._compose(
                "exec",
                "-T",
                "dmail",
                "rm",
                "-f",
                container_tmp,
                timeout=30,
                check=False,
            )
        stalwart_config = backup_dir / "stalwart-config.json"
        self._compose(
            "cp",
            "stalwart:/etc/stalwart/config.json",
            str(stalwart_config),
            timeout=60,
        )
        if not stalwart_config.exists() or stalwart_config.stat().st_size == 0:
            raise UpdaterError("Stalwart configuration backup was empty.")
        os.chmod(stalwart_config, 0o600)
        metadata = {
            "run_id": run_id,
            "created_at": utc_now(),
            "from_version": current_version,
            "to_version": request["version"],
            "tag": request["tag"],
            "previous_image": previous_image,
            "image": request["image"],
            "image_digest": request["image_digest"],
            "commit": request["commit"],
            "files": ["dmail.sqlite", "dmail.env", "stalwart-config.json"],
        }
        metadata_path = backup_dir / "metadata.json"
        metadata_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        os.chmod(metadata_path, 0o600)
        self._prune_backups()
        return backup_dir, sqlite_backup

    def _prune_backups(self) -> None:
        try:
            dirs = sorted(
                [entry for entry in self.backups_dir.iterdir() if entry.is_dir()],
                key=lambda entry: (entry.stat().st_mtime, entry.name),
            )
        except OSError:
            return
        while len(dirs) > self.backup_retention:
            oldest = dirs.pop(0)
            shutil.rmtree(oldest, ignore_errors=True)

    def _execute_update(self, request: dict[str, Any], result: dict[str, Any]) -> None:
        run_id = request["run_id"]
        log(f"update run {run_id}: starting verification for {request['version']}")
        health = fetch_health(self._effective_health_url())
        current_version_text = health["version"]
        current_version = parse_semver_required(current_version_text)
        release = self._verify_release(request, current_version)
        log(f"update run {run_id}: release {release['version']} verified")

        previous_image = read_env_value(self.env_file, "DMAIL_IMAGE")
        backup_dir, sqlite_backup = self._create_backup(
            run_id, request, current_version_text, previous_image
        )
        log(f"update run {run_id}: backed up to {backup_dir}")

        pinned_image = f"{release['image']}@{release['image_digest']}"
        self._run_command(
            [self.docker_bin, "pull", pinned_image],
            timeout=600,
        )
        log(f"update run {run_id}: pulled {pinned_image}")

        env_changed = False
        try:
            set_env_value(self.env_file, "DMAIL_IMAGE", pinned_image)
            env_changed = True
            self._compose(
                "up",
                "-d",
                "--no-build",
                "--no-deps",
                "--force-recreate",
                "dmail",
                timeout=180,
            )
            self._wait_for_health(release["version"], self.health_timeout)
        except Exception as exc:
            error = sanitize_error(exc, 500)
            if not env_changed:
                raise UpdaterError(error) from None
            result["rollback_attempted"] = True
            rollback_error = self._rollback(
                previous_image, sqlite_backup, current_version_text
            )
            if rollback_error is None:
                result["status"] = "rolled_back"
                result["rollback_succeeded"] = True
                result["error"] = sanitize_error(
                    f"Update to {release['version']} failed: {error}; previous version restored.",
                    800,
                )
            else:
                result["status"] = "failed"
                result["rollback_succeeded"] = False
                result["error"] = sanitize_error(
                    f"Update to {release['version']} failed: {error}; rollback failed: {rollback_error}",
                    800,
                )
            return

        result["status"] = "success"
        result["rollback_attempted"] = False
        result["rollback_succeeded"] = None
        result["error"] = None
        log(f"update run {run_id}: updated to {release['version']}")

    def _rollback(
        self,
        previous_image: str | None,
        sqlite_backup: Path,
        previous_version: str,
    ) -> str | None:
        try:
            set_env_value(self.env_file, "DMAIL_IMAGE", previous_image)
        except UpdaterError as exc:
            return f"could not restore environment file: {exc}"
        self._compose("stop", "dmail", timeout=60, check=False)
        if sqlite_backup.exists():
            try:
                self._compose(
                    "run",
                    "--rm",
                    "--no-deps",
                    "--entrypoint",
                    "/usr/local/bin/dmail",
                    "-v",
                    f"{sqlite_backup}:/tmp/dmail-restore.sqlite:ro",
                    "dmail",
                    "backup",
                    "restore-sqlite",
                    "--from",
                    "/tmp/dmail-restore.sqlite",
                    "--force",
                    timeout=120,
                )
            except UpdaterError as exc:
                return f"database restore failed: {exc}"
        else:
            return "database backup is missing"
        try:
            self._compose(
                "up",
                "-d",
                "--no-build",
                "--no-deps",
                "--force-recreate",
                "dmail",
                timeout=180,
            )
            self._wait_for_health(previous_version, self.health_timeout)
        except UpdaterError as exc:
            return f"previous container did not become healthy: {exc}"
        return None


def validate_apply_request(request: dict[str, Any]) -> dict[str, Any]:
    if request.get("protocol") != UPDATER_PROTOCOL_VERSION:
        raise UpdaterError("Unsupported updater protocol version.")
    run_id = request.get("run_id")
    if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
        raise UpdaterError("Update run id is invalid.")
    version = request.get("version")
    tag = request.get("tag")
    if not isinstance(version, str) or not isinstance(tag, str):
        raise UpdaterError("Release version or tag is invalid.")
    parsed_version = parse_semver_required(version)
    if parse_stable_tag(tag) != parsed_version or tag != f"v{parsed_version}":
        raise UpdaterError("Requested release tag is not a stable vX.Y.Z tag.")
    image = request.get("image")
    if (
        not isinstance(image, str)
        or not image
        or len(image) > 256
        or "@" in image
        or not _IMAGE_RE.match(image)
    ):
        raise UpdaterError("Release image reference is invalid.")
    digest = request.get("image_digest")
    if not isinstance(digest, str) or not _SHA256_RE.match(digest):
        raise UpdaterError("Release image digest is invalid.")
    commit = request.get("commit")
    if not isinstance(commit, str) or not _COMMIT_RE.match(commit):
        raise UpdaterError("Release commit is invalid.")
    requested_by = request.get("requested_by")
    if requested_by not in ("manual", "auto"):
        raise UpdaterError("Unknown update trigger.")
    return {
        "run_id": run_id,
        "version": version,
        "tag": tag,
        "image": image,
        "image_digest": digest,
        "commit": commit,
        "requested_by": requested_by,
    }


class UpdaterRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        service: UpdaterService = getattr(self.server, "service")
        raw = self.rfile.readline(MAX_REQUEST_LINE + 1)
        if not raw:
            return
        if len(raw) > MAX_REQUEST_LINE:
            self._send({"ok": False, "message": "Request is too large."})
            return
        try:
            request = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send({"ok": False, "message": "Invalid JSON request."})
            return
        if not isinstance(request, dict):
            self._send({"ok": False, "message": "Request must be a JSON object."})
            return
        command = request.get("command")
        if command == "status":
            self._send(service.status_response())
        elif command == "run_status":
            run_id = request.get("run_id")
            if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id <= 0:
                self._send({"ok": False, "message": "Invalid run id."})
                return
            self._send(service.run_status_response(run_id))
        elif command == "apply":
            self._send(service.handle_apply(request))
        else:
            self._send({"ok": False, "message": "Unknown command."})

    def _send(self, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(data) > MAX_RESPONSE_LINE:
            data = b'{"ok":false,"message":"Response too large."}\n'
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


class ThreadingUnixStreamServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Host-side dmail-updater service. Verifies signed official Dmail "
            "release manifests, backs up Dmail, pulls the pinned image digest, "
            "recreates the Dmail container, healthchecks, and rolls back on failure."
        )
    )
    parser.add_argument("--version", action="version", version=UPDATER_VERSION)
    parser.add_argument(
        "--socket",
        default=os.environ.get("DMAIL_UPDATER_SOCKET", DEFAULT_SOCKET),
        help="Unix socket path (default: /run/dmail-updater/updater.sock)",
    )
    parser.add_argument(
        "--state-dir",
        default=os.environ.get("DMAIL_UPDATER_STATE_DIR", DEFAULT_STATE_DIR),
        help="Private state/backup directory (default: /var/lib/dmail-updater)",
    )
    parser.add_argument(
        "--compose-file",
        default=os.environ.get(
            "DMAIL_UPDATER_COMPOSE_FILE",
            str(Path(__file__).resolve().parent.parent / "compose.yaml"),
        ),
        help="Docker Compose file path",
    )
    parser.add_argument(
        "--env-file",
        default=os.environ.get(
            "DMAIL_UPDATER_ENV_FILE",
            str(Path(__file__).resolve().parent.parent / ".env"),
        ),
        help="Dmail .env file path",
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("DMAIL_UPDATER_PROJECT", DEFAULT_PROJECT),
        help="Docker Compose project name (default: dmail)",
    )
    parser.add_argument(
        "--docker-bin",
        default=os.environ.get("DMAIL_UPDATER_DOCKER", "docker"),
        help="Docker CLI executable (default: docker)",
    )
    parser.add_argument(
        "--openssl-bin",
        default=os.environ.get("DMAIL_UPDATER_OPENSSL", "openssl"),
        help="OpenSSL CLI executable (default: openssl)",
    )
    parser.add_argument(
        "--github-api-base",
        default=os.environ.get("DMAIL_UPDATER_GITHUB_API_BASE", DEFAULT_GITHUB_API_BASE),
        help="GitHub API base URL (default: https://api.github.com)",
    )
    parser.add_argument(
        "--public-key-hex",
        default=os.environ.get("DMAIL_UPDATER_PUBLIC_KEY_HEX", DEFAULT_PUBLIC_KEY_HEX),
        help="Pinned Ed25519 release-signing public key (64 hex characters)",
    )
    parser.add_argument(
        "--health-url",
        default=os.environ.get("DMAIL_UPDATER_HEALTH_URL") or None,
        help="Dmail /healthz URL (default derived from DMAIL_HTTP_PORT in .env)",
    )
    parser.add_argument(
        "--health-timeout",
        type=float,
        default=float(os.environ.get("DMAIL_UPDATER_HEALTH_TIMEOUT", "120")),
        help="Healthcheck timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--health-interval",
        type=float,
        default=float(os.environ.get("DMAIL_UPDATER_HEALTH_INTERVAL", "1")),
        help="Healthcheck poll interval in seconds (default: 1)",
    )
    parser.add_argument(
        "--backup-retention",
        type=int,
        default=int(os.environ.get("DMAIL_UPDATER_BACKUP_RETENTION", "10")),
        help="Number of pre-update backup directories to keep (default: 10)",
    )
    parser.add_argument(
        "--socket-mode",
        default=os.environ.get("DMAIL_UPDATER_SOCKET_MODE", "0660"),
        help="Octal permission mode for the Unix socket (default: 0660)",
    )
    parser.add_argument(
        "--socket-uid",
        type=int,
        default=(
            int(os.environ["DMAIL_UPDATER_SOCKET_UID"])
            if os.environ.get("DMAIL_UPDATER_SOCKET_UID", "").isdigit()
            else None
        ),
        help="Optional UID owner for the socket",
    )
    parser.add_argument(
        "--socket-gid",
        type=int,
        default=(
            int(os.environ["DMAIL_UPDATER_SOCKET_GID"])
            if os.environ.get("DMAIL_UPDATER_SOCKET_GID", "").isdigit()
            else None
        ),
        help="Optional GID owner for the socket",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("DMAIL_UPDATER_LOG_LEVEL", "INFO"),
        help="Logging level (default: INFO)",
    )
    return parser


def serve(config: argparse.Namespace) -> int:
    logging.basicConfig(
        level=getattr(logging, str(config.log_level).upper(), logging.INFO),
        format="%(asctime)s dmail-updater %(levelname)s %(message)s",
    )
    service = UpdaterService(config)
    service.state_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(service.state_dir, 0o700)
    except OSError:
        pass
    socket_path = service.socket_path
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(socket_path.parent, 0o755)
    except OSError:
        pass
    if socket_path.exists():
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        try:
            probe.connect(str(socket_path))
        except OSError:
            socket_path.unlink(missing_ok=True)
        else:
            probe.close()
            raise SystemExit(f"Another dmail-updater is already listening on {socket_path}")
        finally:
            probe.close()
    server = ThreadingUnixStreamServer(str(socket_path), UpdaterRequestHandler)
    server.service = service  # type: ignore[attr-defined]
    try:
        os.chmod(socket_path, service.socket_mode)
        if service.socket_uid is not None or service.socket_gid is not None:
            os.chown(
                socket_path,
                service.socket_uid if service.socket_uid is not None else -1,
                service.socket_gid if service.socket_gid is not None else -1,
            )
    except OSError as exc:
        log(f"could not set socket permissions: {sanitize_error(exc, 180)}")
    stopping = threading.Event()

    def request_shutdown(signum: int, _frame: Any) -> None:
        if stopping.is_set():
            return
        stopping.set()
        log(f"received signal {signum}; shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    log(
        f"dmail-updater {UPDATER_VERSION} listening on {socket_path} "
        f"(project={service.project}, state={service.state_dir})"
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        try:
            socket_path.unlink(missing_ok=True)
        except OSError:
            pass
        log("stopped")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return serve(args)
    except UpdaterError as exc:
        print(f"dmail-updater: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
