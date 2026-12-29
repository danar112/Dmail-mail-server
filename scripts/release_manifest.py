#!/usr/bin/env python3
"""Generate a signed Dmail release manifest and checkum/signature assets.

Used by the GitHub Actions release workflow to create the `release.json`,
`release.json.sha256`, and `release.json.sig` assets for a GitHub Release.
The Ed25519 private key is supplied from the `DMAIL_RELEASE_SIGNING_KEY` Actions
secret and is never written to logs or committed to the repository.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA_VERSION = 1
COMPOSE_SCHEMA_VERSION = 1
PRODUCT = "dmail"
DEFAULT_IMAGE = "ghcr.io/danar112/dmail-mail-server"
DEFAULT_STALWART_VERSION = "1.3.2"
DEFAULT_STALWART_IMAGE = "stalwartlabs/stalwart:v1.3.2"
DEFAULT_STALWART_DIGEST = (
    "sha256:387e8b7a1ff8b51356c67b7f9df2e4832d6f9015ed17237324a5d0207619028a"
)
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_COMMIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/:@-]+$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class ManifestError(RuntimeError):
    pass


def validate_semver(value: str, label: str) -> str:
    trimmed = value.strip()
    if not _SEMVER_RE.match(trimmed):
        raise ManifestError(f"{label} must be a valid semantic version.")
    prerelease = trimmed.split("-", 1)[1].split("+", 1)[0] if "-" in trimmed else ""
    for part in prerelease.split(".") if prerelease else []:
        if part.isdigit() and len(part) > 1 and part.startswith("0"):
            raise ManifestError(f"{label} has an invalid numeric prerelease identifier.")
    return trimmed


def validate_inputs(args: argparse.Namespace) -> dict:
    version = validate_semver(args.version, "version")
    tag = args.tag.strip()
    if tag != f"v{version}":
        raise ManifestError("tag must equal v<version> (for example v0.4.0).")
    if "-" in version and args.auto_update_safe:
        raise ManifestError("pre-release versions cannot be marked auto-update-safe.")
    commit = args.commit.strip()
    if not _COMMIT_RE.match(commit):
        raise ManifestError("commit must be a 40- or 64-character hex SHA.")
    image = args.image.strip()
    if (
        not image
        or len(image) > 256
        or "@" in image
        or not _IMAGE_RE.match(image)
    ):
        raise ManifestError("image must be a valid image reference without a digest.")
    image_digest = args.image_digest.strip()
    if not _SHA256_RE.match(image_digest):
        raise ManifestError("image-digest must be sha256: followed by 64 lowercase hex digits.")
    min_updater = validate_semver(
        args.min_updater_version or version, "min-updater-version"
    )
    stalwart_version = args.stalwart_version.strip()
    if not stalwart_version or len(stalwart_version) > 32:
        raise ManifestError("stalwart-version is invalid.")
    stalwart_image = args.stalwart_image.strip()
    if (
        not stalwart_image
        or len(stalwart_image) > 256
        or "@" in stalwart_image
        or not _IMAGE_RE.match(stalwart_image)
    ):
        raise ManifestError("stalwart-image is invalid.")
    stalwart_digest = args.stalwart_digest.strip()
    if not _SHA256_RE.match(stalwart_digest):
        raise ManifestError("stalwart-digest must be sha256: followed by 64 lowercase hex digits.")
    if args.compose_schema != COMPOSE_SCHEMA_VERSION:
        raise ManifestError(f"compose-schema must be {COMPOSE_SCHEMA_VERSION}.")
    return {
        "schema_version": SCHEMA_VERSION,
        "product": PRODUCT,
        "version": version,
        "tag": tag,
        "commit": commit,
        "image": image,
        "image_digest": image_digest,
        "min_updater_version": min_updater,
        "compose_schema": args.compose_schema,
        "stalwart": {
            "version": stalwart_version,
            "image": stalwart_image,
            "digest": stalwart_digest,
        },
        "auto_update_safe": bool(args.auto_update_safe),
        "migration_reversible": bool(args.migration_reversible),
    }


def sign_manifest(
    manifest_bytes: bytes,
    signing_key: Path,
    openssl_bin: str,
) -> bytes:
    if not signing_key.is_file():
        raise ManifestError(f"Signing key file not found: {signing_key}")
    with tempfile.TemporaryDirectory(prefix="dmail-manifest-sign-") as temp:
        temp_dir = Path(temp)
        manifest_path = temp_dir / "release.json"
        signature_path = temp_dir / "release.json.sig.raw"
        manifest_path.write_bytes(manifest_bytes)
        try:
            completed = subprocess.run(
                [
                    openssl_bin,
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    str(signing_key),
                    "-rawin",
                    "-in",
                    str(manifest_path),
                    "-out",
                    str(signature_path),
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ManifestError(f"Could not run OpenSSL signing: {exc}") from None
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip().splitlines()
            raise ManifestError(
                "OpenSSL could not sign the release manifest"
                + (f": {detail[-1][:200]}" if detail else ".")
            )
        signature = signature_path.read_bytes()
        if len(signature) != 64:
            raise ManifestError("Generated Ed25519 signature is not 64 bytes.")
        return signature


def generate(args: argparse.Namespace) -> dict:
    manifest = validate_inputs(args)
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    signing_key = Path(args.signing_key)
    signature = sign_manifest(manifest_bytes, signing_key, args.openssl_bin)
    checksum = hashlib.sha256(manifest_bytes).hexdigest()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "release.json").write_bytes(manifest_bytes)
    (output_dir / "release.json.sha256").write_text(
        f"{checksum}  release.json\n", encoding="ascii"
    )
    (output_dir / "release.json.sig").write_text(
        base64.b64encode(signature).decode("ascii") + "\n",
        encoding="ascii",
    )
    return {
        "version": manifest["version"],
        "tag": manifest["tag"],
        "image_digest": manifest["image_digest"],
        "checksum": checksum,
        "output_dir": str(output_dir),
        "auto_update_safe": manifest["auto_update_safe"],
        "migration_reversible": manifest["migration_reversible"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate release.json, release.json.sha256, and release.json.sig."
    )
    parser.add_argument("--version", required=True, help="Dmail version without leading v")
    parser.add_argument("--tag", required=True, help="Release tag (v<version>)")
    parser.add_argument("--commit", required=True, help="40-character commit SHA")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="OCI image repository")
    parser.add_argument("--image-digest", required=True, help="Pinned image digest (sha256:...)")
    parser.add_argument(
        "--min-updater-version",
        default=None,
        help="Minimum dmail-updater version (default: release version)",
    )
    parser.add_argument("--stalwart-version", default=DEFAULT_STALWART_VERSION)
    parser.add_argument("--stalwart-image", default=DEFAULT_STALWART_IMAGE)
    parser.add_argument("--stalwart-digest", default=DEFAULT_STALWART_DIGEST)
    parser.add_argument(
        "--compose-schema", type=int, default=COMPOSE_SCHEMA_VERSION
    )
    parser.add_argument("--auto-update-safe", action="store_true")
    parser.add_argument("--migration-reversible", action="store_true")
    parser.add_argument("--signing-key", required=True, help="Ed25519 private key PEM path")
    parser.add_argument("--openssl-bin", default="openssl")
    parser.add_argument("--output-dir", default="release-assets")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        summary = generate(args)
    except ManifestError as exc:
        print(f"release-manifest: {exc}", file=sys.stderr)
        return 1
    print(
        f"Generated release manifest for {summary['version']} "
        f"(image {summary['image_digest']}, checksum {summary['checksum']}, "
        f"auto_update_safe={summary['auto_update_safe']}, "
        f"migration_reversible={summary['migration_reversible']}) "
        f"in {summary['output_dir']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
