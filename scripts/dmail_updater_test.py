#!/usr/bin/env python3
"""Unit and orchestration tests for the host-side dmail-updater script."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "dmail-updater.py"
SPEC = importlib.util.spec_from_file_location("dmail_updater", SCRIPT_PATH)
assert SPEC and SPEC.loader
updater = importlib.util.module_from_spec(SPEC)
sys.modules["dmail_updater"] = updater
SPEC.loader.exec_module(updater)


def generate_ed25519_keypair(workdir: pathlib.Path) -> tuple[pathlib.Path, str]:
    private_key = workdir / "private.pem"
    public_der = workdir / "public.der"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private_key)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "pkey",
            "-in",
            str(private_key),
            "-pubout",
            "-outform",
            "DER",
            "-out",
            str(public_der),
        ],
        check=True,
        capture_output=True,
    )
    return private_key, public_der.read_bytes()[-32:].hex()


def openssl_sign(private_key: pathlib.Path, data: bytes, workdir: pathlib.Path) -> bytes:
    message = workdir / "sign-message.bin"
    signature = workdir / "sign-signature.bin"
    message.write_bytes(data)
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(private_key),
            "-rawin",
            "-in",
            str(message),
            "-out",
            str(signature),
        ],
        check=True,
        capture_output=True,
    )
    return signature.read_bytes()


def sample_manifest(version: str = "0.4.0") -> dict:
    return {
        "schema_version": 1,
        "product": "dmail",
        "version": version,
        "tag": f"v{version}",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "image": "ghcr.io/danar112/dmail-mail-server",
        "image_digest": "sha256:" + "ab" * 32,
        "min_updater_version": "0.4.0-alpha.9",
        "compose_schema": 1,
        "stalwart": {
            "version": "1.3.2",
            "image": "stalwartlabs/stalwart:v1.3.2",
            "digest": "sha256:" + "cd" * 32,
        },
        "auto_update_safe": True,
        "migration_reversible": True,
    }


class FakeReleaseServer:
    def __init__(
        self,
        *,
        manifest: dict,
        private_key: pathlib.Path,
        workdir: pathlib.Path,
        tamper_signature: bool = False,
        tamper_checksum: bool = False,
    ) -> None:
        self.workdir = workdir
        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        checksum = hashlib.sha256(manifest_bytes).hexdigest()
        if tamper_checksum:
            checksum = "0" * 64
        signature = openssl_sign(private_key, manifest_bytes, workdir)
        if tamper_signature:
            signature = bytes([signature[0] ^ 0xFF]) + signature[1:]
        self.assets = {
            "release.json": manifest_bytes,
            "release.json.sha256": f"{checksum}  release.json\n".encode(),
            "release.json.sig": base64.b64encode(signature) + b"\n",
        }
        self.tag = manifest["tag"]
        self.manifest = manifest
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                if parsed.path == (
                    "/repos/danar112/Dmail-mail-server/releases/tags/"
                    + server.tag
                ):
                    base_url = f"http://127.0.0.1:{server.port}"
                    payload = {
                        "tag_name": server.tag,
                        "name": f"Dmail {server.manifest['version']}",
                        "body": "test",
                        "draft": False,
                        "prerelease": False,
                        "assets": [
                            {
                                "name": name,
                                "browser_download_url": f"{base_url}/assets/{name}",
                            }
                            for name in server.assets
                        ],
                    }
                    data = json.dumps(payload).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if parsed.path.startswith("/assets/"):
                    name = parsed.path[len("/assets/") :]
                    data = server.assets.get(name)
                    if data is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class FakeHealthServer:
    def __init__(self, version_file: pathlib.Path) -> None:
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                try:
                    version = server.version_file.read_text().strip()
                except OSError:
                    self.send_response(503)
                    self.end_headers()
                    return
                data = json.dumps(
                    {"status": "ok", "service": "dmail", "version": version}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.version_file = version_file
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.health_url = f"http://127.0.0.1:{self.httpd.server_address[1]}/healthz"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


FAKE_DOCKER = r'''#!/usr/bin/env python3
import json
import os
import pathlib
import sys

args = sys.argv[1:]
log_path = os.environ["FAKE_DOCKER_LOG"]
with open(log_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(args) + "\n")


def flag(name):
    return os.environ.get(name) == "1"


def compose_env_file(args):
    for index, arg in enumerate(args):
        if arg == "--env-file" and index + 1 < len(args):
            return pathlib.Path(args[index + 1])
    return pathlib.Path(".env")


def compose_subcommand(args):
    index = 1
    known = {"exec", "cp", "up", "stop", "run", "ps", "pull"}
    while index < len(args):
        if args[index] in known:
            return index, args[index], args[index + 1 :]
        if args[index] in ("-p", "--env-file", "-f", "--project-name"):
            index += 2
        else:
            index += 1
    return None, None, []


if args and args[0] == "pull":
    if flag("FAKE_DOCKER_FAIL_PULL"):
        sys.stderr.write("simulated pull failure\n")
        sys.exit(1)
    sys.exit(0)

if args and args[0] == "compose":
    _, command, rest = compose_subcommand(args)
    env_file = compose_env_file(args)
    if command == "exec":
        if flag("FAKE_DOCKER_FAIL_BACKUP"):
            sys.stderr.write("simulated backup failure\n")
            sys.exit(1)
        sys.exit(0)
    if command == "cp":
        if len(rest) >= 2:
            source, destination = rest[0], rest[1]
            pathlib.Path(destination).write_bytes(
                b'{"fake":"stalwart"}' if source.startswith("stalwart:") else b"fake-sqlite"
            )
        sys.exit(0)
    if command == "stop":
        sys.exit(0)
    if command == "run":
        if flag("FAKE_DOCKER_FAIL_RESTORE"):
            sys.stderr.write("simulated restore failure\n")
            sys.exit(1)
        sys.exit(0)
    if command == "up":
        marker = "abababababababababababababababababababababababababababababababab"
        try:
            env_text = env_file.read_text(encoding="utf-8")
        except OSError:
            env_text = ""
        new_image = marker in env_text
        if new_image and (flag("FAKE_DOCKER_FAIL_NEW_UP") or flag("FAKE_DOCKER_FAIL_ALL_UP")):
            sys.stderr.write("simulated new container startup failure\n")
            sys.exit(1)
        if not new_image and flag("FAKE_DOCKER_FAIL_ALL_UP"):
            sys.stderr.write("simulated rollback startup failure\n")
            sys.exit(1)
        version_file = os.environ["FAKE_DOCKER_HEALTH_FILE"]
        if new_image:
            version = os.environ.get("FAKE_DOCKER_WRONG_HEALTH_VERSION", "0.4.0")
        else:
            version = os.environ.get("FAKE_DOCKER_OLD_VERSION", "0.4.0-alpha.11")
        pathlib.Path(version_file).write_text(version, encoding="utf-8")
        sys.exit(0)
sys.stderr.write(f"unsupported fake docker command: {args}\n")
sys.exit(1)
'''


def make_service(
    workdir: pathlib.Path,
    *,
    github_base: str,
    public_key_hex: str,
    health_url: str,
    docker_bin: pathlib.Path,
    env_file: pathlib.Path,
) -> updater.UpdaterService:
    config = argparse.Namespace(
        socket=str(workdir / "updater.sock"),
        state_dir=str(workdir / "state"),
        compose_file=str(workdir / "compose.yaml"),
        env_file=str(env_file),
        project="dmail",
        docker_bin=str(docker_bin),
        openssl_bin="openssl",
        github_api_base=github_base,
        public_key_hex=public_key_hex,
        health_timeout=0.5,
        health_interval=0.05,
        backup_retention=3,
        socket_mode="0666",
        socket_uid=None,
        socket_gid=None,
        health_url=health_url,
        log_level="CRITICAL",
    )
    (workdir / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    service = updater.UpdaterService(config)
    service.state_dir.mkdir(parents=True, exist_ok=True)
    service.backups_dir.mkdir(parents=True, exist_ok=True)
    return service


class SemVerTests(unittest.TestCase):
    def test_semver_ordering_and_stable_tags(self) -> None:
        self.assertLess(updater.SemVer.parse("0.4.0-alpha.11"), updater.SemVer.parse("0.4.0"))
        self.assertLess(updater.SemVer.parse("0.4.0-alpha.9"), updater.SemVer.parse("0.4.0-alpha.11"))
        self.assertLess(updater.SemVer.parse("0.4.2"), updater.SemVer.parse("0.4.10"))
        self.assertEqual(updater.SemVer.parse("1.2.3+build"), updater.SemVer.parse("1.2.3"))
        self.assertEqual(str(updater.parse_stable_tag("v1.2.3")), "1.2.3")
        for bad in ("1.2.3", "v1.2", "v1.2.3-rc.1", "v1.2.3+build", "v01.2.3", "v1.2.x"):
            self.assertIsNone(updater.parse_stable_tag(bad), bad)


class EnvAndManifestTests(unittest.TestCase):
    def test_env_value_update_preserves_lines_and_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            env_file = pathlib.Path(temp) / ".env"
            env_file.write_text("# comment\nDMAIL_MASTER_KEY=abc\nDMAIL_IMAGE=old/image@sha256:1\nOTHER=1\n")
            env_file.chmod(0o640)
            updater.set_env_value(env_file, "DMAIL_IMAGE", "ghcr.io/test@sha256:abc")
            content = env_file.read_text()
            self.assertIn("DMAIL_IMAGE=ghcr.io/test@sha256:abc\n", content)
            self.assertIn("DMAIL_MASTER_KEY=abc\n", content)
            self.assertIn("OTHER=1\n", content)
            self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o640)
            self.assertEqual(
                updater.read_env_value(env_file, "DMAIL_IMAGE"),
                "ghcr.io/test@sha256:abc",
            )
            updater.set_env_value(env_file, "DMAIL_IMAGE", None)
            self.assertNotIn("DMAIL_IMAGE", env_file.read_text())
            self.assertIsNone(updater.read_env_value(env_file, "DMAIL_IMAGE"))

    def test_manifest_validation_rules(self) -> None:
        valid = sample_manifest()
        updater.validate_manifest_shape(valid)
        bad_cases = []
        bad = dict(valid)
        bad["schema_version"] = 2
        bad_cases.append(bad)
        bad = dict(valid)
        bad["image_digest"] = "sha256:xyz"
        bad_cases.append(bad)
        bad = dict(valid)
        bad["stalwart"] = dict(valid["stalwart"])
        bad["stalwart"]["digest"] = "md5:123"
        bad_cases.append(bad)
        bad = dict(valid)
        bad["extra"] = True
        bad_cases.append(bad)
        bad = dict(valid)
        bad["auto_update_safe"] = 1
        bad_cases.append(bad)
        bad = dict(valid)
        bad["tag"] = "v0.4.1"
        bad_cases.append(bad)
        bad = dict(valid)
        bad["image"] = "evil.example/other/image"
        bad_cases.append(bad)
        bad = dict(valid)
        bad["stalwart"] = dict(valid["stalwart"])
        bad["stalwart"]["image"] = "evil.example/stalwart:v1"
        bad_cases.append(bad)
        for bad in bad_cases:
            with self.assertRaises(updater.UpdaterError):
                updater.validate_manifest_shape(bad)

    def test_validate_apply_request(self) -> None:
        valid = {
            "command": "apply",
            "protocol": 1,
            "run_id": 7,
            "version": "0.4.0",
            "tag": "v0.4.0",
            "image": "ghcr.io/danar112/dmail-mail-server",
            "image_digest": "sha256:" + "ab" * 32,
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "requested_by": "manual",
        }
        cleaned = updater.validate_apply_request(valid)
        self.assertEqual(cleaned["run_id"], 7)
        for field, value in (
            ("protocol", 2),
            ("run_id", 0),
            ("version", "0.4.0-rc.1"),
            ("tag", "v0.4.1"),
            ("image_digest", "sha256:abc"),
            ("commit", "short"),
            ("requested_by", "user"),
        ):
            payload = dict(valid)
            payload[field] = value
            with self.assertRaises(updater.UpdaterError, msg=field):
                updater.validate_apply_request(payload)

    def test_openssl_ed25519_signature_verification(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_ed25519_keypair(workdir)
            message = b"verified manifest bytes"
            signature = openssl_sign(private_key, message, workdir)
            updater.verify_ed25519_signature(
                "openssl",
                bytes.fromhex(public_hex),
                message,
                signature,
                workdir,
            )
            with self.assertRaises(updater.UpdaterError):
                updater.verify_ed25519_signature(
                    "openssl",
                    bytes.fromhex(public_hex),
                    message + b"!",
                    signature,
                    workdir,
                )


class ReleaseVerificationTests(unittest.TestCase):
    def test_verify_release_and_reject_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_ed25519_keypair(workdir)
            manifest = sample_manifest()
            server = FakeReleaseServer(
                manifest=manifest, private_key=private_key, workdir=workdir
            )
            try:
                env_file = workdir / ".env"
                env_file.write_text("DMAIL_HTTP_PORT=8080\n")
                docker_bin = workdir / "docker"
                docker_bin.write_text("#!/bin/sh\nexit 0\n")
                docker_bin.chmod(0o755)
                health_file = workdir / "health"
                health_file.write_text("0.4.0-alpha.11")
                health = FakeHealthServer(health_file)
                try:
                    service = make_service(
                        workdir,
                        github_base=server.base_url,
                        public_key_hex=public_hex,
                        health_url=health.health_url,
                        docker_bin=docker_bin,
                        env_file=env_file,
                    )
                    request = updater.validate_apply_request(
                        {
                            "command": "apply",
                            "protocol": 1,
                            "run_id": 1,
                            "version": "0.4.0",
                            "tag": "v0.4.0",
                            "image": manifest["image"],
                            "image_digest": manifest["image_digest"],
                            "commit": manifest["commit"],
                            "requested_by": "manual",
                        }
                    )
                    release = service._verify_release(
                        request, updater.SemVer.parse("0.4.0-alpha.11")
                    )
                    self.assertEqual(release["version"], "0.4.0")
                    self.assertEqual(release["manifest"], manifest)
                    with self.assertRaises(updater.UpdaterError):
                        service._verify_release(
                            request, updater.SemVer.parse("1.0.0")
                        )
                finally:
                    health.close()
            finally:
                server.close()

            tampered = FakeReleaseServer(
                manifest=manifest,
                private_key=private_key,
                workdir=workdir,
                tamper_signature=True,
            )
            try:
                env_file = workdir / ".env"
                docker_bin = workdir / "docker"
                service = make_service(
                    workdir,
                    github_base=tampered.base_url,
                    public_key_hex=public_hex,
                    health_url="http://127.0.0.1:1/healthz",
                    docker_bin=docker_bin,
                    env_file=env_file,
                )
                request = updater.validate_apply_request(
                    {
                        "command": "apply",
                        "protocol": 1,
                        "run_id": 2,
                        "version": "0.4.0",
                        "tag": "v0.4.0",
                        "image": manifest["image"],
                        "image_digest": manifest["image_digest"],
                        "commit": manifest["commit"],
                        "requested_by": "manual",
                    }
                )
                with self.assertRaisesRegex(updater.UpdaterError, "signature"):
                    service._verify_release(
                        request, updater.SemVer.parse("0.4.0-alpha.11")
                    )
            finally:
                tampered.close()


class UpdateExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.workdir = pathlib.Path(self.temp.name)
        self.private_key, self.public_hex = generate_ed25519_keypair(self.workdir)
        self.manifest = sample_manifest()
        self.server = FakeReleaseServer(
            manifest=self.manifest,
            private_key=self.private_key,
            workdir=self.workdir,
        )
        self.health_file = self.workdir / "health-version"
        self.health_file.write_text("0.4.0-alpha.11")
        self.health = FakeHealthServer(self.health_file)
        self.docker_bin = self.workdir / "fake-docker"
        self.docker_bin.write_text(FAKE_DOCKER)
        self.docker_bin.chmod(0o755)
        self.docker_log = self.workdir / "docker.log"
        self.env_file = self.workdir / ".env"
        self.env_file.write_text(
            "DMAIL_MASTER_KEY=secret-not-in-logs\nDMAIL_HTTP_PORT=8080\n"
        )
        os.environ["FAKE_DOCKER_LOG"] = str(self.docker_log)
        os.environ["FAKE_DOCKER_HEALTH_FILE"] = str(self.health_file)
        for name in (
            "FAKE_DOCKER_FAIL_PULL",
            "FAKE_DOCKER_FAIL_BACKUP",
            "FAKE_DOCKER_FAIL_NEW_UP",
            "FAKE_DOCKER_FAIL_ALL_UP",
            "FAKE_DOCKER_FAIL_RESTORE",
            "FAKE_DOCKER_WRONG_HEALTH_VERSION",
        ):
            os.environ.pop(name, None)

    def tearDown(self) -> None:
        self.health.close()
        self.server.close()
        self.temp.cleanup()

    def service(self) -> updater.UpdaterService:
        return make_service(
            self.workdir,
            github_base=self.server.base_url,
            public_key_hex=self.public_hex,
            health_url=self.health.health_url,
            docker_bin=self.docker_bin,
            env_file=self.env_file,
        )

    def request(self, run_id: int = 1) -> dict:
        return updater.validate_apply_request(
            {
                "command": "apply",
                "protocol": 1,
                "run_id": run_id,
                "version": "0.4.0",
                "tag": "v0.4.0",
                "image": self.manifest["image"],
                "image_digest": self.manifest["image_digest"],
                "commit": self.manifest["commit"],
                "requested_by": "manual",
            }
        )

    def result_for(self, run_id: int = 1) -> dict:
        return {
            "run_id": run_id,
            "status": "failed",
            "finished_at": None,
            "duration_ms": None,
            "rollback_attempted": False,
            "rollback_succeeded": None,
            "error": None,
        }

    def docker_commands(self) -> list[list[str]]:
        if not self.docker_log.exists():
            return []
        return [json.loads(line) for line in self.docker_log.read_text().splitlines() if line]

    def test_successful_update_backs_up_pulls_and_healthchecks(self) -> None:
        service = self.service()
        result = self.result_for()
        service._execute_update(self.request(1), result)
        self.assertEqual(result["status"], "success")
        self.assertFalse(result["rollback_attempted"])
        self.assertIsNone(result["error"])
        self.assertEqual(
            updater.read_env_value(self.env_file, "DMAIL_IMAGE"),
            f"{self.manifest['image']}@{self.manifest['image_digest']}",
        )
        backups = list((service.state_dir / "backups").iterdir())
        self.assertEqual(len(backups), 1)
        backup = backups[0]
        self.assertTrue((backup / "dmail.sqlite").is_file())
        self.assertTrue((backup / "dmail.env").is_file())
        self.assertTrue((backup / "stalwart-config.json").is_file())
        self.assertTrue((backup / "metadata.json").is_file())
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o700)
        commands = self.docker_commands()
        self.assertTrue(any(cmd[0] == "pull" for cmd in commands))
        compose_concat = [" ".join(cmd) for cmd in commands]
        self.assertTrue(any("backup snapshot-sqlite" in line for line in compose_concat))
        self.assertTrue(any(" cp " in f" {line} " for line in compose_concat))
        self.assertTrue(any(" up -d --no-build --no-deps --force-recreate dmail" in line for line in compose_concat))
        self.assertNotIn("secret-not-in-logs", self.docker_log.read_text())
        self.assertEqual(self.health_file.read_text(), "0.4.0")

    def test_failed_startup_rolls_back_image_database_and_health(self) -> None:
        os.environ["FAKE_DOCKER_FAIL_NEW_UP"] = "1"
        self.env_file.write_text(
            self.env_file.read_text() + "DMAIL_IMAGE=old.local@sha256:" + "0" * 64 + "\n"
        )
        service = self.service()
        result = self.result_for(2)
        service._execute_update(self.request(2), result)
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_succeeded"])
        self.assertIn("previous version restored", result["error"])
        self.assertIn("old.local@sha256:" + "0" * 64, self.env_file.read_text())
        commands = [" ".join(cmd) for cmd in self.docker_commands()]
        self.assertTrue(any(" stop dmail" in line for line in commands))
        self.assertTrue(any(" run --rm --no-deps --entrypoint /usr/local/bin/dmail -v " in line for line in commands))
        self.assertTrue(any("backup restore-sqlite --from /tmp/dmail-restore.sqlite --force" in line for line in commands))
        ups = [line for line in commands if " up -d --no-build --no-deps --force-recreate dmail" in line]
        self.assertEqual(len(ups), 2)
        self.assertEqual(self.health_file.read_text(), "0.4.0-alpha.11")

    def test_failed_healthcheck_triggers_rollback(self) -> None:
        os.environ["FAKE_DOCKER_WRONG_HEALTH_VERSION"] = "0.4.99"
        service = self.service()
        result = self.result_for(3)
        service._execute_update(self.request(3), result)
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["rollback_attempted"])
        self.assertTrue(result["rollback_succeeded"])
        self.assertIn("healthcheck", result["error"])
        self.assertIsNone(updater.read_env_value(self.env_file, "DMAIL_IMAGE"))
        self.assertEqual(self.health_file.read_text(), "0.4.0-alpha.11")

    def test_failed_rollback_reports_failure_and_restores_env(self) -> None:
        os.environ["FAKE_DOCKER_FAIL_ALL_UP"] = "1"
        service = self.service()
        result = self.result_for(4)
        service._execute_update(self.request(4), result)
        self.assertEqual(result["status"], "failed")
        self.assertTrue(result["rollback_attempted"])
        self.assertFalse(result["rollback_succeeded"])
        self.assertIn("rollback failed", result["error"])
        self.assertIsNone(updater.read_env_value(self.env_file, "DMAIL_IMAGE"))

    def test_pull_failure_leaves_env_and_database_untouched(self) -> None:
        os.environ["FAKE_DOCKER_FAIL_PULL"] = "1"
        service = self.service()
        result = self.result_for(5)
        with self.assertRaisesRegex(updater.UpdaterError, "simulated pull failure"):
            service._execute_update(self.request(5), result)
        self.assertFalse(result["rollback_attempted"])
        self.assertIsNone(result["error"])
        self.assertIsNone(updater.read_env_value(self.env_file, "DMAIL_IMAGE"))
        commands = [" ".join(cmd) for cmd in self.docker_commands()]
        self.assertFalse(any(" up -d" in line for line in commands))
        self.assertEqual(self.health_file.read_text(), "0.4.0-alpha.11")


class ProtocolAndStateTests(unittest.TestCase):
    def test_status_run_status_and_apply_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_ed25519_keypair(workdir)
            env_file = workdir / ".env"
            env_file.write_text("DMAIL_HTTP_PORT=8080\n")
            docker_bin = workdir / "docker"
            docker_bin.write_text("#!/bin/sh\nexit 0\n")
            docker_bin.chmod(0o755)
            service = make_service(
                workdir,
                github_base="http://127.0.0.1:1",
                public_key_hex=public_hex,
                health_url="http://127.0.0.1:1/healthz",
                docker_bin=docker_bin,
                env_file=env_file,
            )
            status = service.status_response()
            self.assertTrue(status["ok"])
            self.assertEqual(status["service"], "dmail-updater")
            self.assertEqual(status["protocol"], 1)
            self.assertEqual(status["version"], updater.UPDATER_VERSION)
            self.assertFalse(status["busy"])
            self.assertEqual(
                service.run_status_response(99),
                {"ok": True, "found": False, "run": None},
            )
            service.state["results"]["99"] = {
                "run_id": 99,
                "status": "success",
                "finished_at": "2026-12-29T00:00:00Z",
                "duration_ms": 1234,
                "rollback_attempted": False,
                "rollback_succeeded": None,
                "error": None,
            }
            found = service.run_status_response(99)
            self.assertTrue(found["found"])
            self.assertEqual(found["run"]["status"], "success")
            bad = service.handle_apply({"command": "apply", "protocol": 1})
            self.assertFalse(bad["ok"])
            self.assertFalse(bad["accepted"])

    def test_state_persistence_recovers_interrupted_active_run(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_ed25519_keypair(workdir)
            env_file = workdir / ".env"
            env_file.write_text("DMAIL_HTTP_PORT=8080\n")
            docker_bin = workdir / "docker"
            docker_bin.write_text("#!/bin/sh\nexit 0\n")
            docker_bin.chmod(0o755)
            state_dir = workdir / "state"
            state_dir.mkdir(mode=0o700)
            (state_dir / "state.json").write_text(
                json.dumps(
                    {
                        "active_run": {
                            "run_id": 77,
                            "version": "0.4.0",
                            "tag": "v0.4.0",
                            "started_at": "2026-12-29T00:00:00Z",
                        },
                        "results": {},
                    }
                )
            )
            service = make_service(
                workdir,
                github_base="http://127.0.0.1:1",
                public_key_hex=public_hex,
                health_url="http://127.0.0.1:1/healthz",
                docker_bin=docker_bin,
                env_file=env_file,
            )
            status = service.status_response()
            self.assertFalse(status["busy"])
            found = service.run_status_response(77)
            self.assertTrue(found["found"])
            self.assertEqual(found["run"]["status"], "failed")
            self.assertIn("restarted", found["run"]["error"])


if __name__ == "__main__":
    unittest.main()
