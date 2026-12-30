#!/usr/bin/env python3
"""Tests for the signed release manifest asset generator."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPT_PATH = pathlib.Path(__file__).resolve().parent / "release_manifest.py"
UPDATER_PATH = pathlib.Path(__file__).resolve().parent / "dmail-updater.py"


def load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


manifest = load_module("release_manifest", SCRIPT_PATH)
updater = load_module("dmail_updater_for_manifest_tests", UPDATER_PATH)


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


class ReleaseManifestTests(unittest.TestCase):
    def test_generates_valid_signed_manifest_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_keypair(workdir)
            output = workdir / "assets"
            args = manifest.build_parser().parse_args(
                [
                    "--version",
                    "0.4.0",
                    "--tag",
                    "v0.4.0",
                    "--commit",
                    "0123456789abcdef0123456789abcdef01234567",
                    "--image-digest",
                    "sha256:" + "ab" * 32,
                    "--auto-update-safe",
                    "--migration-reversible",
                    "--signing-key",
                    str(private_key),
                    "--output-dir",
                    str(output),
                ]
            )
            summary = manifest.generate(args)
            self.assertEqual(summary["version"], "0.4.0")
            manifest_bytes = (output / "release.json").read_bytes()
            parsed = json.loads(manifest_bytes)
            self.assertEqual(parsed["schema_version"], 1)
            self.assertEqual(parsed["product"], "dmail")
            self.assertEqual(parsed["image"], "ghcr.io/danar112/dmail-mail-server")
            self.assertEqual(parsed["stalwart"]["version"], "1.3.2")
            self.assertTrue(parsed["auto_update_safe"])
            self.assertTrue(parsed["migration_reversible"])
            updater.validate_manifest_shape(parsed)
            checksum = (output / "release.json.sha256").read_text().split()[0]
            self.assertEqual(checksum, hashlib.sha256(manifest_bytes).hexdigest())
            signature = base64.b64decode((output / "release.json.sig").read_text().strip())
            self.assertEqual(len(signature), 64)
            updater.verify_ed25519_signature(
                "openssl",
                bytes.fromhex(public_hex),
                manifest_bytes,
                signature,
                workdir,
            )

    def test_prerelease_manifest_is_manual_only_and_valid_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workdir = pathlib.Path(temp)
            private_key, public_hex = generate_keypair(workdir)
            output = workdir / "assets"
            args = manifest.build_parser().parse_args(
                [
                    "--version",
                    "0.4.0-alpha.18",
                    "--tag",
                    "v0.4.0-alpha.18",
                    "--commit",
                    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                    "--image-digest",
                    "sha256:" + "cd" * 32,
                    "--migration-reversible",
                    "--signing-key",
                    str(private_key),
                    "--output-dir",
                    str(output),
                ]
            )
            summary = manifest.generate(args)
            self.assertFalse(summary["auto_update_safe"])
            parsed = json.loads((output / "release.json").read_text())
            updater.validate_manifest_shape(parsed)
            self.assertEqual(parsed["tag"], "v0.4.0-alpha.18")
            self.assertEqual(parsed["min_updater_version"], "0.4.0-alpha.18")
            manifest_bytes = (output / "release.json").read_bytes()
            signature = base64.b64decode((output / "release.json.sig").read_text().strip())
            updater.verify_ed25519_signature(
                "openssl",
                bytes.fromhex(public_hex),
                manifest_bytes,
                signature,
                workdir,
            )

    def test_rejects_prerelease_auto_update_and_bad_inputs(self) -> None:
        base_args = {
            "version": "0.4.0-alpha.18",
            "tag": "v0.4.0-alpha.18",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "image": manifest.DEFAULT_IMAGE,
            "image_digest": "sha256:" + "ab" * 32,
            "min_updater_version": None,
            "stalwart_version": "1.3.2",
            "stalwart_image": manifest.DEFAULT_STALWART_IMAGE,
            "stalwart_digest": manifest.DEFAULT_STALWART_DIGEST,
            "compose_schema": 1,
            "auto_update_safe": True,
            "migration_reversible": True,
        }
        with self.assertRaisesRegex(manifest.ManifestError, "pre-release"):
            manifest.validate_inputs(argparse_namespace(base_args))
        for field, value, pattern in (
            ("tag", "v0.4.1", "tag"),
            ("commit", "short", "commit"),
            ("image_digest", "sha256:xyz", "image-digest"),
            ("version", "not-a-version", "version"),
            ("stalwart_digest", "bad", "stalwart-digest"),
            ("compose_schema", 2, "compose-schema"),
        ):
            payload = dict(base_args)
            payload["auto_update_safe"] = False
            payload[field] = value
            with self.assertRaisesRegex(manifest.ManifestError, pattern):
                manifest.validate_inputs(argparse_namespace(payload))
        bad_version = dict(base_args)
        bad_version["auto_update_safe"] = False
        bad_version["version"] = "01.2.3"
        with self.assertRaisesRegex(manifest.ManifestError, "version"):
            manifest.validate_inputs(argparse_namespace(bad_version))


def argparse_namespace(values: dict) -> object:
    class Namespace:
        pass

    namespace = Namespace()
    for key, value in values.items():
        setattr(namespace, key, value)
    return namespace


if __name__ == "__main__":
    unittest.main()
