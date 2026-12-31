#!/usr/bin/env python3
"""Tests for the read-only published-release dry-run verifier."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import verify_release  # noqa: E402


def load_manifest_module():
    spec = importlib.util.spec_from_file_location(
        "release_manifest_for_verify_tests", SCRIPT_DIR / "release_manifest.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


manifest = load_manifest_module()


def generate_keypair(workdir: pathlib.Path) -> tuple[pathlib.Path, str]:
    private_key = workdir / "signing.pem"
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


class FakeRelease:
    def __init__(
        self,
        *,
        tag: str,
        prerelease: bool,
        assets: dict[str, bytes],
        digest: str,
        index_platforms: list[dict],
    ) -> None:
        self.tag = tag
        self.prerelease = prerelease
        self.assets = assets
        self.digest = digest
        self.index_platforms = index_platforms
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def send_json(self, payload: dict, status: int = 200, headers: dict | None = None) -> None:
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                parts = urlsplit(self.path)
                path = parts.path
                prefix = "/repos/danar112/Dmail-mail-server/releases/tags/"
                if path.startswith(prefix):
                    requested = unquote(path[len(prefix) :])
                    if requested != fake.tag:
                        self.send_json({"message": "Not Found"}, 404)
                        return
                    base = f"http://127.0.0.1:{self.server.server_port}"
                    self.send_json(
                        {
                            "tag_name": fake.tag,
                            "draft": False,
                            "prerelease": fake.prerelease,
                            "assets": [
                                {
                                    "name": name,
                                    "browser_download_url": f"{base}/assets/{name}",
                                }
                                for name in fake.assets
                            ],
                        }
                    )
                    return
                if path.startswith("/assets/"):
                    name = path[len("/assets/") :]
                    data = fake.assets.get(name)
                    if data is None:
                        self.send_json({"message": "Not Found"}, 404)
                        return
                    self.send_response(200)
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if path == "/token":
                    self.send_json({"token": "fake-token"})
                    return
                registry_prefix = "/v2/danar112/dmail-mail-server/manifests/"
                if path.startswith(registry_prefix):
                    if self.headers.get("Authorization") != "Bearer fake-token":
                        self.send_json({"errors": [{"code": "UNAUTHORIZED"}]}, 401)
                        return
                    tag = unquote(path[len(registry_prefix) :])
                    if tag != fake.tag.lstrip("v"):
                        self.send_json({"errors": [{"code": "MANIFEST_UNKNOWN"}]}, 404)
                        return
                    self.send_json(
                        {"schemaVersion": 2, "manifests": fake.index_platforms},
                        headers={"Docker-Content-Digest": fake.digest},
                    )
                    return
                self.send_json({"message": "Not Found"}, 404)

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


def build_assets(
    workdir: pathlib.Path,
    private_key: pathlib.Path,
    *,
    version: str,
    auto_update_safe: bool,
) -> tuple[dict[str, bytes], dict]:
    output = workdir / f"assets-{version}"
    args = [
        "--version",
        version,
        "--tag",
        f"v{version}",
        "--commit",
        "0123456789abcdef0123456789abcdef01234567",
        "--image-digest",
        "sha256:" + "ab" * 32,
        "--min-updater-version",
        "0.4.0-alpha.9",
        "--signing-key",
        str(private_key),
        "--output-dir",
        str(output),
    ]
    if auto_update_safe:
        args.extend(["--auto-update-safe", "--migration-reversible"])
    else:
        args.append("--migration-reversible")
    manifest.generate(manifest.build_parser().parse_args(args))
    assets = {
        name: (output / name).read_bytes()
        for name in ("release.json", "release.json.sha256", "release.json.sig")
    }
    parsed = json.loads(assets["release.json"])
    return assets, parsed


class VerifyReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.workdir = pathlib.Path(self.temp.name)
        self.private_key, self.public_hex = generate_keypair(self.workdir)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_stable_release_dry_run_verifies_all_assets_and_registry(self) -> None:
        assets, parsed = build_assets(
            self.workdir, self.private_key, version="0.4.0", auto_update_safe=True
        )
        fake = FakeRelease(
            tag="v0.4.0",
            prerelease=False,
            assets=assets,
            digest=parsed["image_digest"],
            index_platforms=[
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        )
        try:
            result = verify_release.verify_release(
                tag="v0.4.0",
                github_api_base=fake.url,
                registry_url=fake.url,
                public_key_hex=self.public_hex,
            )
            self.assertTrue(result["dry_run"])
            self.assertTrue(result["signature_verified"])
            self.assertTrue(result["checksum_verified"])
            self.assertTrue(result["stable"])
            self.assertTrue(result["auto_update_safe"])
            self.assertEqual(result["registry"]["digest"], parsed["image_digest"])
            self.assertEqual(
                result["registry"]["platforms"], ["linux/amd64", "linux/arm64"]
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = verify_release.main(
                    [
                        "--tag",
                        "v0.4.0",
                        "--github-api-base",
                        fake.url,
                        "--registry-url",
                        fake.url,
                        "--public-key-hex",
                        self.public_hex,
                        "--json",
                    ]
                )
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["version"], "0.4.0")
            self.assertTrue(payload["dry_run"])
        finally:
            fake.close()

    def test_prerelease_requires_allow_flag_and_manual_only(self) -> None:
        assets, parsed = build_assets(
            self.workdir, self.private_key, version="0.4.0-alpha.26", auto_update_safe=False
        )
        fake = FakeRelease(
            tag="v0.4.0-alpha.26",
            prerelease=True,
            assets=assets,
            digest=parsed["image_digest"],
            index_platforms=[
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        )
        try:
            with self.assertRaisesRegex(verify_release.ReleaseVerifyError, "pre-release"):
                verify_release.verify_release(
                    tag="v0.4.0-alpha.26",
                    github_api_base=fake.url,
                    registry_url=fake.url,
                    public_key_hex=self.public_hex,
                )
            result = verify_release.verify_release(
                tag="v0.4.0-alpha.26",
                github_api_base=fake.url,
                registry_url=fake.url,
                public_key_hex=self.public_hex,
                allow_prerelease=True,
            )
            self.assertFalse(result["stable"])
            self.assertFalse(result["auto_update_safe"])
            self.assertTrue(result["signature_verified"])
        finally:
            fake.close()

    def test_rejects_tampered_checksum_stale_updater_and_bad_registry(self) -> None:
        assets, parsed = build_assets(
            self.workdir, self.private_key, version="0.4.0", auto_update_safe=True
        )
        tampered = dict(assets)
        tampered["release.json.sha256"] = b"0" * 64 + b"  release.json\n"
        fake = FakeRelease(
            tag="v0.4.0",
            prerelease=False,
            assets=tampered,
            digest=parsed["image_digest"],
            index_platforms=[
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        )
        try:
            with self.assertRaisesRegex(
                verify_release.ReleaseVerifyError, "checksum"
            ):
                verify_release.verify_release(
                    tag="v0.4.0",
                    github_api_base=fake.url,
                    registry_url=fake.url,
                    public_key_hex=self.public_hex,
                )
        finally:
            fake.close()

        # Wrong min_updater_version is rejected before registry checks.
        fake = FakeRelease(
            tag="v0.4.0",
            prerelease=False,
            assets=assets,
            digest=parsed["image_digest"],
            index_platforms=[
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        )
        try:
            with self.assertRaisesRegex(verify_release.ReleaseVerifyError, "older"):
                verify_release.verify_release(
                    tag="v0.4.0",
                    github_api_base=fake.url,
                    registry_url=fake.url,
                    public_key_hex=self.public_hex,
                    updater_version="0.4.0-alpha.1",
                )
        finally:
            fake.close()

        # Registry digest mismatch.
        fake = FakeRelease(
            tag="v0.4.0",
            prerelease=False,
            assets=assets,
            digest="sha256:" + "00" * 32,
            index_platforms=[
                {"platform": {"os": "linux", "architecture": "amd64"}},
                {"platform": {"os": "linux", "architecture": "arm64"}},
            ],
        )
        try:
            with self.assertRaisesRegex(verify_release.ReleaseVerifyError, "digest"):
                verify_release.verify_release(
                    tag="v0.4.0",
                    github_api_base=fake.url,
                    registry_url=fake.url,
                    public_key_hex=self.public_hex,
                )
        finally:
            fake.close()

        # Missing arm64 platform.
        fake = FakeRelease(
            tag="v0.4.0",
            prerelease=False,
            assets=assets,
            digest=parsed["image_digest"],
            index_platforms=[{"platform": {"os": "linux", "architecture": "amd64"}}],
        )
        try:
            with self.assertRaisesRegex(
                verify_release.ReleaseVerifyError, "linux/arm64"
            ):
                verify_release.verify_release(
                    tag="v0.4.0",
                    github_api_base=fake.url,
                    registry_url=fake.url,
                    public_key_hex=self.public_hex,
                )
        finally:
            fake.close()


if __name__ == "__main__":
    unittest.main()
