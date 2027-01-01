#!/usr/bin/env python3
"""Unit tests for the Stalwart TLS certificate deploy hook."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "deploy_stalwart_cert.py"
SPEC = importlib.util.spec_from_file_location("deploy_stalwart_cert", SCRIPT_PATH)
assert SPEC and SPEC.loader
deploy = importlib.util.module_from_spec(SPEC)
sys.modules["deploy_stalwart_cert"] = deploy
SPEC.loader.exec_module(deploy)


def generate_certificate(
    workdir: pathlib.Path,
    name: str,
    *,
    san: str = "DNS:mail.example.test,DNS:autodiscover.example.test",
    encrypted: bool = False,
) -> tuple[pathlib.Path, pathlib.Path]:
    cert = workdir / f"{name}.crt"
    key = workdir / f"{name}.key"
    if encrypted:
        subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-aes-256-cbc",
                "-pass",
                "pass:test-secret",
                "-out",
                str(key),
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-new",
                "-x509",
                "-key",
                str(key),
                "-passin",
                "pass:test-secret",
                "-out",
                str(cert),
                "-days",
                "30",
                "-subj",
                "/CN=mail.example.test",
                "-addext",
                f"subjectAltName={san}",
            ],
            check=True,
            capture_output=True,
        )
    else:
        subprocess.run(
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
                "/CN=mail.example.test",
                "-addext",
                f"subjectAltName={san}",
            ],
            check=True,
            capture_output=True,
        )
    return cert, key


def certificate_metadata(pem: str) -> dict:
    result = subprocess.run(
        ["openssl", "x509", "-noout", "-ext", "subjectAltName", "-issuer"],
        input=pem,
        text=True,
        check=True,
        capture_output=True,
    )
    names = {}
    issuer = ""
    for line in result.stdout.splitlines():
        if line.startswith("issuer="):
            issuer = line.split("=", 1)[1].strip()
        for name in re.findall(r"DNS:([^,\s]+)", line):
            names[name] = True
    return {"issuer": issuer, "subjectAlternativeNames": names}


class FakeStalwart:
    def __init__(self, accepted_auth: set[str]) -> None:
        self.accepted_auth = accepted_auth
        self.certificates: dict[str, dict] = {}
        self.next_id = 1
        self.default_certificate_id: str | None = None
        self.created = 0
        self.updated = 0
        self.reloads = 0
        self.requests = 0
        self.fail_reload = False
        self.fail_create = False
        self.private_keys_seen: list[str] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
                fake.requests += 1
                length = int(self.headers.get("content-length", "0"))
                body = self.rfile.read(length)
                auth = self.headers.get("authorization", "")
                if auth not in fake.accepted_auth:
                    self.send_response(401)
                    self.send_header("content-type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}')
                    return
                payload = json.loads(body)
                method, arguments, call_id = payload["methodCalls"][0]
                result = fake.handle(method, arguments)
                response = {"methodResponses": [[method, result, call_id]]}
                raw = json.dumps(response).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def add_existing(self, pem: str, key: str = "synthetic-key") -> str:
        certificate_id = f"cert{self.next_id}"
        self.next_id += 1
        metadata = certificate_metadata(pem)
        self.certificates[certificate_id] = {
            "id": certificate_id,
            "certificate": {"@type": "Text", "value": pem},
            "privateKey": {"@type": "Text", "secret": key},
            "issuer": metadata["issuer"],
            "subjectAlternativeNames": metadata["subjectAlternativeNames"],
            "notValidAfter": "2030-01-01T00:00:00Z",
        }
        return certificate_id

    def handle(self, method: str, arguments: dict) -> dict:
        if method == "x:Certificate/query":
            return {"accountId": "b", "ids": sorted(self.certificates)}
        if method == "x:Certificate/get":
            wanted = set(
                arguments.get(
                    "properties",
                    [
                        "id",
                        "certificate",
                        "privateKey",
                        "issuer",
                        "notValidAfter",
                        "subjectAlternativeNames",
                    ],
                )
            )
            items = []
            for certificate_id in arguments.get("ids", []):
                item = self.certificates.get(certificate_id)
                if item is None:
                    continue
                projected = {"id": certificate_id}
                for key in (
                    "certificate",
                    "privateKey",
                    "issuer",
                    "notValidAfter",
                    "subjectAlternativeNames",
                ):
                    if key in wanted and key in item:
                        projected[key] = item[key]
                items.append(projected)
            return {"accountId": "b", "list": items, "notFound": []}
        if method == "x:Certificate/set":
            if "create" in arguments:
                if self.fail_create:
                    return {
                        "accountId": "b",
                        "notCreated": {
                            key: {"type": "invalidProperties", "description": "rejected"}
                            for key in arguments["create"]
                        },
                    }
                created = {}
                for key, value in arguments["create"].items():
                    pem = value["certificate"]["value"]
                    secret = value["privateKey"]["secret"]
                    self.private_keys_seen.append(secret)
                    certificate_id = f"cert{self.next_id}"
                    self.next_id += 1
                    metadata = certificate_metadata(pem)
                    self.certificates[certificate_id] = {
                        "id": certificate_id,
                        "certificate": {"@type": "Text", "value": pem},
                        "privateKey": {"@type": "Text", "secret": secret},
                        "issuer": metadata["issuer"],
                        "subjectAlternativeNames": metadata["subjectAlternativeNames"],
                        "notValidAfter": "2030-01-01T00:00:00Z",
                    }
                    self.created += 1
                    created[key] = {
                        "id": certificate_id,
                        "issuer": metadata["issuer"],
                        "subjectAlternativeNames": metadata["subjectAlternativeNames"],
                        "notValidAfter": "2030-01-01T00:00:00Z",
                    }
                return {"accountId": "b", "created": created, "notCreated": {}}
            if "update" in arguments:
                updated = {}
                not_updated = {}
                for certificate_id, patch in arguments["update"].items():
                    item = self.certificates.get(certificate_id)
                    if item is None:
                        not_updated[certificate_id] = {"type": "notFound"}
                        continue
                    if "certificate" in patch:
                        pem = patch["certificate"]["value"]
                        metadata = certificate_metadata(pem)
                        item["certificate"] = patch["certificate"]
                        item["issuer"] = metadata["issuer"]
                        item["subjectAlternativeNames"] = metadata[
                            "subjectAlternativeNames"
                        ]
                    if "privateKey" in patch:
                        item["privateKey"] = patch["privateKey"]
                        self.private_keys_seen.append(patch["privateKey"]["secret"])
                    updated[certificate_id] = None
                    self.updated += 1
                return {
                    "accountId": "b",
                    "updated": updated,
                    "notUpdated": not_updated,
                }
            raise AssertionError("unexpected Certificate/set payload")
        if method == "x:SystemSettings/get":
            return {
                "accountId": "b",
                "list": [
                    {
                        "id": "singleton",
                        "defaultCertificateId": self.default_certificate_id,
                    }
                ],
                "notFound": [],
            }
        if method == "x:SystemSettings/set":
            patch = arguments["update"]["singleton"]
            if "defaultCertificateId" in patch:
                self.default_certificate_id = patch["defaultCertificateId"]
            return {"accountId": "b", "updated": {"singleton": None}}
        if method == "x:Action/set":
            action = arguments["create"]["reload"]["@type"]
            if action != "ReloadTlsCertificates" or self.fail_reload:
                return {
                    "accountId": "b",
                    "notCreated": {"reload": {"type": "forbidden"}},
                }
            self.reloads += 1
            return {"accountId": "b", "created": {"reload": {"id": "a1"}}}
        raise AssertionError(f"unexpected method {method}")


def write_env(path: pathlib.Path, **values: str) -> None:
    path.write_text(
        "".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8"
    )


class DeployStalwartCertTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.workdir = pathlib.Path(self.temp.name)
        self.cert, self.key = generate_certificate(self.workdir, "valid")
        self.env_file = self.workdir / "dmail.env"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def run_cli(self, args: list[str]) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = deploy.main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def base_args(self, fake: FakeStalwart | None = None) -> list[str]:
        args = ["--cert", str(self.cert), "--key", str(self.key), "--env-file", str(self.env_file)]
        if fake is not None:
            args.extend(["--stalwart-url", fake.url])
        return args

    def test_creates_updates_certificate_sets_default_and_reloads(self) -> None:
        fake = FakeStalwart({"Bearer test-token"})
        try:
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="test-token",
            )
            code, stdout, stderr = self.run_cli(self.base_args(fake) + ["--json"])
            self.assertEqual(code, 0, stderr)
            self.assertEqual(fake.created, 1)
            self.assertEqual(fake.updated, 0)
            self.assertEqual(fake.reloads, 1)
            certificate_id = fake.default_certificate_id
            self.assertIsNotNone(certificate_id)
            result = json.loads(stdout)
            self.assertEqual(result["action"], "created")
            self.assertEqual(result["certificate_id"], certificate_id)
            self.assertTrue(result["default_certificate_updated"])
            self.assertTrue(result["reloaded"])
            self.assertEqual(
                result["subject_alternative_names"],
                ["autodiscover.example.test", "mail.example.test"],
            )
            self.assertNotIn("test-token", stdout)
            self.assertNotIn("PRIVATE KEY", stdout)
            key_text = self.key.read_text(encoding="utf-8")
            self.assertNotIn(key_text.strip(), stdout)

            replacement_cert, replacement_key = generate_certificate(
                self.workdir, "replacement"
            )
            self.cert, self.key = replacement_cert, replacement_key
            code, stdout, stderr = self.run_cli(self.base_args(fake))
            self.assertEqual(code, 0, stderr)
            self.assertEqual(fake.created, 1, "existing certificate should be updated")
            self.assertEqual(fake.updated, 1)
            self.assertEqual(fake.reloads, 2)
            self.assertIn("updated", stdout)
            self.assertIn("TLS certificates reloaded", stdout)
            self.assertNotIn("PRIVATE KEY", stdout)
            self.assertNotIn("test-token", stdout)
            self.assertEqual(
                fake.default_certificate_id,
                certificate_id,
                "default certificate should stay pointed at the updated object",
            )
        finally:
            fake.close()

    def test_matches_existing_wildcard_certificate_and_keeps_default(self) -> None:
        wildcard_cert, _ = generate_certificate(
            self.workdir, "wildcard", san="DNS:*.example.test"
        )
        fake = FakeStalwart({"Bearer test-token"})
        try:
            existing_id = fake.add_existing(wildcard_cert.read_text(encoding="utf-8"))
            fake.default_certificate_id = existing_id
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="test-token",
            )
            code, stdout, stderr = self.run_cli(self.base_args(fake) + ["--json"])
            self.assertEqual(code, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result["certificate_id"], existing_id)
            self.assertEqual(result["action"], "updated")
            self.assertEqual(fake.created, 0)
            self.assertEqual(fake.updated, 1)
            self.assertFalse(result["default_certificate_updated"])
            self.assertEqual(fake.reloads, 1)
        finally:
            fake.close()

    def test_if_changed_writes_state_and_skips_when_cert_remains_deployed(self) -> None:
        fake = FakeStalwart({"Bearer test-token"})
        state_file = self.workdir / "state" / "mail.sha256"
        try:
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="test-token",
            )
            args = self.base_args(fake) + [
                "--if-changed",
                "--state-file",
                str(state_file),
                "--json",
            ]
            code, stdout, stderr = self.run_cli(args)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(fake.reloads, 1)
            certificate_id = fake.default_certificate_id
            fingerprint = state_file.read_text(encoding="utf-8").strip()
            self.assertEqual(len(fingerprint), 64)
            self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
            before = fake.requests
            code, stdout, stderr = self.run_cli(args)
            self.assertEqual(code, 0, stderr)
            self.assertGreater(fake.requests, before, "skip must verify Stalwart state")
            self.assertEqual(fake.created, 1)
            self.assertEqual(fake.updated, 0)
            self.assertEqual(fake.reloads, 1)
            result = json.loads(stdout)
            self.assertTrue(result["unchanged"])
            self.assertTrue(result["skipped"])
            self.assertTrue(result["verified"])
            self.assertEqual(result["certificate_id"], certificate_id)
        finally:
            fake.close()

    def test_if_changed_redeploys_after_stalwart_certificate_reset(self) -> None:
        fake = FakeStalwart({"Bearer test-token"})
        state_file = self.workdir / "state" / "mail.sha256"
        try:
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="test-token",
            )
            args = self.base_args(fake) + [
                "--if-changed",
                "--state-file",
                str(state_file),
                "--json",
            ]
            code, stdout, stderr = self.run_cli(args)
            self.assertEqual(code, 0, stderr)
            self.assertEqual(fake.reloads, 1)
            fake.certificates.clear()
            fake.default_certificate_id = None
            fake.created = 0
            fake.reloads = 0
            code, stdout, stderr = self.run_cli(args)
            self.assertEqual(code, 0, stderr)
            result = json.loads(stdout)
            self.assertNotIn("skipped", result)
            self.assertNotIn("unchanged", result)
            self.assertEqual(result["action"], "created")
            self.assertEqual(fake.created, 1)
            self.assertEqual(fake.reloads, 1)
            self.assertIsNotNone(fake.default_certificate_id)
        finally:
            fake.close()

    def test_validates_hostname_key_match_and_encrypted_keys(self) -> None:
        other_cert, other_key = generate_certificate(
            self.workdir, "other", san="DNS:other.example.test"
        )
        encrypted_cert, encrypted_key = generate_certificate(
            self.workdir, "encrypted", encrypted=True
        )
        write_env(
            self.env_file,
            DMAIL_MAIL_HOSTNAME="mail.example.test",
            DMAIL_STALWART_TOKEN="super-secret-token",
        )
        cases = [
            (
                [str(self.cert), str(self.key), "wrong.example.test"],
                "does not cover",
            ),
            ([str(self.cert), str(other_key), None], "does not match"),
            ([str(encrypted_cert), str(encrypted_key), None], "unencrypted"),
            ([str(other_cert), str(self.key), "other.example.test"], "does not match"),
            ([str(self.workdir / "missing.crt"), str(self.key), None], "Could not read"),
            ([str(self.cert), str(self.key), "not a hostname"], "not a valid"),
        ]
        for (cert, key, hostname), expected in cases:
            with self.subTest(expected=expected, cert=cert, hostname=hostname):
                args = [
                    "--cert",
                    cert,
                    "--key",
                    key,
                    "--env-file",
                    str(self.env_file),
                    "--stalwart-url",
                    "http://127.0.0.1:1",
                ]
                if hostname is not None:
                    args.extend(["--hostname", hostname])
                code, stdout, stderr = self.run_cli(args)
                self.assertEqual(code, 1)
                self.assertIn(expected, stderr)
                self.assertNotIn("super-secret-token", stderr)
                self.assertNotIn("PRIVATE KEY", stderr + stdout)

    def test_admin_credentials_fallback_after_token_rejected(self) -> None:
        fake = FakeStalwart(
            {"Basic " + base64.b64encode(b"admin@example.test:admin-pass").decode()}
        )
        credentials = self.workdir / "stalwart-admin.json"
        credentials.write_text(
            json.dumps({"username": "admin@example.test", "password": "admin-pass"}),
            encoding="utf-8",
        )
        try:
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="expired-token",
            )
            code, stdout, stderr = self.run_cli(
                self.base_args(fake)
                + ["--admin-credentials", str(credentials), "--json"]
            )
            self.assertEqual(code, 0, stderr)
            result = json.loads(stdout)
            self.assertEqual(result["action"], "created")
            self.assertEqual(fake.created, 1)
            self.assertNotIn("expired-token", stdout + stderr)
            self.assertNotIn("admin-pass", stdout + stderr)
        finally:
            fake.close()

    def test_api_failure_is_reported_without_writing_state(self) -> None:
        fake = FakeStalwart({"Bearer test-token"})
        fake.fail_reload = True
        state_file = self.workdir / "failure.sha256"
        try:
            write_env(
                self.env_file,
                DMAIL_MAIL_HOSTNAME="mail.example.test",
                DMAIL_STALWART_TOKEN="test-token",
            )
            code, stdout, stderr = self.run_cli(
                self.base_args(fake)
                + ["--if-changed", "--state-file", str(state_file)]
            )
            self.assertEqual(code, 1)
            self.assertIn("ReloadTlsCertificates", stderr)
            self.assertFalse(state_file.exists())
            self.assertNotIn("PRIVATE KEY", stdout + stderr)
        finally:
            fake.close()

    def test_shell_wrapper_and_env_file_parsing(self) -> None:
        wrapper = pathlib.Path(__file__).resolve().parent / "deploy-stalwart-cert.sh"
        result = subprocess.run(
            [str(wrapper), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--cert", result.stdout)
        env = self.workdir / "quoted.env"
        env.write_text(
            "# comment\nDMAIL_MAIL_HOSTNAME='mail.example.test'\n"
            'DMAIL_STALWART_TOKEN="token-value"\n',
            encoding="utf-8",
        )
        parsed = deploy.parse_env_file(env)
        self.assertEqual(parsed["DMAIL_MAIL_HOSTNAME"], "mail.example.test")
        self.assertEqual(parsed["DMAIL_STALWART_TOKEN"], "token-value")
        self.assertTrue(deploy.host_matches("mail.example.test", "*.example.test"))
        self.assertFalse(deploy.host_matches("a.b.example.test", "*.example.test"))
        self.assertTrue(deploy.host_matches("mail.example.test", "MAIL.EXAMPLE.TEST."))


if __name__ == "__main__":
    unittest.main()
