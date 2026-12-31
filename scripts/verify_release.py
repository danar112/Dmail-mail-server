#!/usr/bin/env python3
"""Read-only dry run for a published Dmail GitHub release.

Verifies the GitHub release metadata, signed manifest assets, checksum,
Ed25519 signature, manifest shape/compatibility, and the GHCR multi-architecture
image digest/platforms without pulling the image or modifying the local host.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
DEFAULT_GITHUB_API_BASE = "https://api.github.com"
DEFAULT_REGISTRY_URL = "https://ghcr.io"
DEFAULT_PUBLIC_KEY_HEX = (
    "aacef9351e16cb937435fb0789908013960ce4b740fca2afdab3182ba900dd64"
)
OFFICIAL_IMAGE = "ghcr.io/danar112/dmail-mail-server"
EXPECTED_PLATFORMS = {"linux/amd64", "linux/arm64"}
MAX_RELEASE_JSON = 1024 * 1024
MAX_MANIFEST = 64 * 1024
MAX_CHECKSUM = 512
MAX_SIGNATURE = 1024
MAX_REGISTRY_RESPONSE = 1024 * 1024
HTTP_TIMEOUT = 20
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class ReleaseVerifyError(RuntimeError):
    """A user-facing dry-run verification failure."""


def load_updater_module():
    path = SCRIPT_DIR / "dmail-updater.py"
    spec = importlib.util.spec_from_file_location("dmail_updater_for_dry_run", path)
    if spec is None or spec.loader is None:
        raise ReleaseVerifyError("Could not load scripts/dmail-updater.py.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def http_get(
    url: str,
    max_bytes: int,
    headers: dict[str, str] | None = None,
) -> tuple[bytes, Any]:
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            data = response.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ReleaseVerifyError(
                    f"Response from {url} exceeded {max_bytes} bytes."
                )
            return data, response.headers
    except urllib.error.HTTPError as exc:
        try:
            detail = exc.read(256).decode("utf-8", "replace").strip()
            suffix = f": {detail}" if detail else ""
            raise ReleaseVerifyError(
                f"HTTP {exc.code} while fetching {url}{suffix}"
            ) from None
        finally:
            exc.close()
    except urllib.error.URLError as exc:
        raise ReleaseVerifyError(f"Could not reach {url}: {exc.reason}") from None
    except TimeoutError:
        raise ReleaseVerifyError(f"Request timed out: {url}") from None


def fetch_release(
    tag: str, github_api_base: str, updater: Any
) -> dict[str, Any]:
    base = github_api_base.rstrip("/")
    url = (
        f"{base}/repos/{updater.OFFICIAL_REPOSITORY}/releases/tags/"
        f"{urllib.parse.quote(tag, safe='')}"
    )
    raw, _ = http_get(
        url,
        MAX_RELEASE_JSON,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "dmail-release-dry-run",
        },
    )
    try:
        release = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReleaseVerifyError("GitHub release response was not valid JSON.") from None
    if not isinstance(release, dict):
        raise ReleaseVerifyError("GitHub release response was not an object.")
    return release


def extract_assets(release: dict[str, Any]) -> dict[str, str]:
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
    for required in ("release.json", "release.json.sha256", "release.json.sig"):
        if required not in assets:
            raise ReleaseVerifyError(f"Release asset {required} is missing.")
    return assets


def verify_manifest_assets(
    assets: dict[str, str],
    public_key_hex: str,
    openssl_bin: str,
    updater: Any,
    workdir: pathlib.Path,
) -> dict[str, Any]:
    manifest_bytes, _ = http_get(assets["release.json"], MAX_MANIFEST)
    checksum_bytes, _ = http_get(assets["release.json.sha256"], MAX_CHECKSUM)
    signature_bytes, _ = http_get(assets["release.json.sig"], MAX_SIGNATURE)

    checksum_text = checksum_bytes.decode("utf-8", errors="replace").strip()
    expected_checksum = checksum_text.split()[0] if checksum_text else ""
    if not _HEX64_RE.fullmatch(expected_checksum.lower()):
        raise ReleaseVerifyError("Release checksum file is invalid.")
    if expected_checksum.lower() != hashlib.sha256(manifest_bytes).hexdigest():
        raise ReleaseVerifyError("Release manifest checksum does not match.")

    try:
        signature = base64.b64decode(
            signature_bytes.decode("ascii").strip().replace("\n", "").replace("\r", ""),
            validate=True,
        )
    except (UnicodeDecodeError, ValueError):
        raise ReleaseVerifyError("Release manifest signature is malformed.") from None
    if len(signature) != 64:
        raise ReleaseVerifyError("Release manifest signature is malformed.")
    try:
        public_key = bytes.fromhex(public_key_hex)
    except ValueError:
        raise ReleaseVerifyError("Public key must be 64 hexadecimal characters.") from None
    if len(public_key) != 32:
        raise ReleaseVerifyError("Public key must be 64 hexadecimal characters.")
    try:
        updater.verify_ed25519_signature(
            openssl_bin, public_key, manifest_bytes, signature, workdir
        )
    except Exception as exc:  # UpdaterError or subprocess-related wrapper
        raise ReleaseVerifyError(f"Ed25519 signature verification failed: {exc}") from None

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReleaseVerifyError("Release manifest is not valid JSON.") from None
    if not isinstance(manifest, dict):
        raise ReleaseVerifyError("Release manifest is not a JSON object.")
    try:
        updater.validate_manifest_shape(manifest)
    except Exception as exc:
        raise ReleaseVerifyError(f"Release manifest is invalid: {exc}") from None
    return manifest


def verify_registry_image(
    manifest: dict[str, Any], registry_url: str
) -> dict[str, Any]:
    image = manifest["image"]
    if image != OFFICIAL_IMAGE:
        raise ReleaseVerifyError(
            f"Release image `{image}` is not the official Dmail image `{OFFICIAL_IMAGE}`."
        )
    repository = image.split("/", 1)[1]
    base = registry_url.rstrip("/")
    token_url = (
        f"{base}/token?"
        + urllib.parse.urlencode(
            {
                "service": "ghcr.io",
                "scope": f"repository:{repository}:pull",
            }
        )
    )
    token_bytes, _ = http_get(token_url, MAX_REGISTRY_RESPONSE)
    try:
        token = json.loads(token_bytes.decode("utf-8")).get("token")
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        token = None
    if not isinstance(token, str) or not token:
        raise ReleaseVerifyError("Registry token response did not contain a token.")

    tag = manifest["version"]
    manifest_url = f"{base}/v2/{repository}/manifests/{urllib.parse.quote(tag, safe='')}"
    index_bytes, headers = http_get(
        manifest_url,
        MAX_REGISTRY_RESPONSE,
        headers={
            "Accept": (
                "application/vnd.oci.image.index.v1+json, "
                "application/vnd.docker.distribution.manifest.list.v2+json, "
                "application/vnd.oci.image.manifest.v1+json, "
                "application/vnd.docker.distribution.manifest.v2+json"
            ),
            "Authorization": f"Bearer {token}",
        },
    )
    digest = headers.get("Docker-Content-Digest")
    if digest != manifest["image_digest"]:
        raise ReleaseVerifyError(
            f"Registry digest {digest!r} does not match manifest image_digest "
            f"{manifest['image_digest']!r}."
        )
    try:
        index = json.loads(index_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReleaseVerifyError("Registry manifest response was not valid JSON.") from None
    entries = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(entries, list):
        raise ReleaseVerifyError("Registry image is not a multi-architecture index.")
    platforms: set[str] = set()
    for entry in entries:
        platform = entry.get("platform") if isinstance(entry, dict) else None
        if isinstance(platform, dict):
            os_name = platform.get("os")
            arch = platform.get("architecture")
            if isinstance(os_name, str) and isinstance(arch, str):
                platforms.add(f"{os_name}/{arch}")
    missing = sorted(EXPECTED_PLATFORMS - platforms)
    if missing:
        raise ReleaseVerifyError(
            "Registry image is missing required platform(s): " + ", ".join(missing)
        )
    return {
        "repository": image,
        "tag": tag,
        "digest": digest,
        "platforms": sorted(platforms),
        "digest_matches": True,
    }


def verify_release(
    *,
    tag: str,
    github_api_base: str = DEFAULT_GITHUB_API_BASE,
    registry_url: str = DEFAULT_REGISTRY_URL,
    public_key_hex: str = DEFAULT_PUBLIC_KEY_HEX,
    openssl_bin: str = "openssl",
    updater_version: str | None = None,
    allow_prerelease: bool = False,
) -> dict[str, Any]:
    updater = load_updater_module()
    if not tag.startswith("v"):
        raise ReleaseVerifyError("Tag must include the leading v (for example v1.0.0).")
    release = fetch_release(tag, github_api_base, updater)
    if release.get("draft") is not False:
        raise ReleaseVerifyError("Release is a draft.")
    prerelease = bool(release.get("prerelease"))
    if release.get("tag_name") != tag:
        raise ReleaseVerifyError(
            f"GitHub release tag {release.get('tag_name')!r} does not match {tag!r}."
        )
    if prerelease and not allow_prerelease:
        raise ReleaseVerifyError(
            "Release is a pre-release; use --allow-prerelease for manual-only dry runs."
        )

    assets = extract_assets(release)
    with tempfile.TemporaryDirectory(prefix="dmail-release-verify-") as temp:
        manifest = verify_manifest_assets(
            assets,
            public_key_hex,
            openssl_bin,
            updater,
            pathlib.Path(temp),
        )
    expected_tag = f"v{manifest['version']}"
    if manifest["tag"] != tag or expected_tag != tag:
        raise ReleaseVerifyError(
            f"Release manifest version/tag {manifest['version']}/{manifest['tag']} "
            f"does not match requested tag {tag}."
        )

    if not allow_prerelease:
        if prerelease:
            raise ReleaseVerifyError("Release is a pre-release.")
        try:
            updater.parse_stable_tag(tag)
        except Exception as exc:
            raise ReleaseVerifyError(f"Release tag is not a stable vX.Y.Z tag: {exc}") from None
        if not manifest["auto_update_safe"]:
            raise ReleaseVerifyError(
                "Stable release is marked manual-only (auto_update_safe is false)."
            )
        if not manifest["migration_reversible"]:
            raise ReleaseVerifyError(
                "Stable release has irreversible migrations; automatic updates are not allowed."
            )
        if manifest["stalwart"]["version"] != updater.SUPPORTED_STALWART_VERSION:
            raise ReleaseVerifyError(
                f"Release requires Stalwart {manifest['stalwart']['version']}; "
                f"this updater supports {updater.SUPPORTED_STALWART_VERSION}."
            )
        minimum_updater = updater.parse_semver_required(manifest["min_updater_version"])
        running_updater = updater.parse_semver_required(
            updater_version or updater.UPDATER_VERSION
        )
        if running_updater < minimum_updater:
            raise ReleaseVerifyError(
                f"Updater version {running_updater} is older than required {minimum_updater}."
            )

    registry = verify_registry_image(manifest, registry_url)
    return {
        "tag": tag,
        "version": manifest["version"],
        "stable": not prerelease,
        "auto_update_safe": manifest["auto_update_safe"],
        "migration_reversible": manifest["migration_reversible"],
        "min_updater_version": manifest["min_updater_version"],
        "signature_verified": True,
        "checksum_verified": True,
        "manifest": manifest,
        "registry": registry,
        "dry_run": True,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a published Dmail release (manifest/checksum/Ed25519 signature, "
            "stable eligibility, and GHCR multi-arch image digest) without installing it."
        )
    )
    parser.add_argument("--tag", required=True, help="Release tag, for example v1.0.0")
    parser.add_argument(
        "--allow-prerelease",
        action="store_true",
        help="Allow a pre-release (manual-only) artifact check; stable eligibility is not required.",
    )
    parser.add_argument(
        "--github-api-base",
        default=os.environ.get("DMAIL_RELEASE_GITHUB_API_BASE", DEFAULT_GITHUB_API_BASE),
    )
    parser.add_argument(
        "--registry-url",
        default=os.environ.get("DMAIL_RELEASE_REGISTRY_URL", DEFAULT_REGISTRY_URL),
    )
    parser.add_argument(
        "--public-key-hex",
        default=os.environ.get("DMAIL_RELEASE_PUBLIC_KEY_HEX", DEFAULT_PUBLIC_KEY_HEX),
    )
    parser.add_argument("--openssl-bin", default="openssl")
    parser.add_argument(
        "--updater-version",
        default=None,
        help="Updater version to compare against min_updater_version (default: repository updater version).",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON result.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = verify_release(
            tag=args.tag,
            github_api_base=args.github_api_base,
            registry_url=args.registry_url,
            public_key_hex=args.public_key_hex,
            openssl_bin=args.openssl_bin,
            updater_version=args.updater_version,
            allow_prerelease=args.allow_prerelease,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            mode = "stable auto-update eligible" if not args.allow_prerelease else (
                "stable" if result["stable"] else "pre-release/manual-only"
            )
            print(
                f"Verified release {result['tag']} ({mode}): "
                f"manifest checksum and Ed25519 signature valid; "
                f"image {result['registry']['repository']}:{result['registry']['tag']} "
                f"digest {result['registry']['digest']} "
                f"platforms {', '.join(result['registry']['platforms'])}; dry run only."
            )
        return 0
    except ReleaseVerifyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
