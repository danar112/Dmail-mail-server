#!/usr/bin/env python3
"""Deploy a renewed TLS certificate and private key to Stalwart's management API.

The script validates the certificate/key pair locally with OpenSSL, finds an
existing Stalwart certificate covering the mail hostname (or creates one),
updates it through the JMAP management API, selects it as the default
certificate, triggers ``ReloadTlsCertificates``, and never prints or logs the
private key or API token.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
MAX_UPLOAD_BYTES = 256 * 1024
DEFAULT_TIMEOUT = 20
HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


class DeployError(Exception):
    """A user-facing deployment error that never includes secret material."""


class AuthError(DeployError):
    """Stalwart rejected the configured credentials."""


def parse_env_file(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DeployError(f"Could not read environment file {path}: {exc}") from exc
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def normalize_hostname(raw: str) -> str:
    hostname = raw.strip().lower().rstrip(".")
    if not hostname or not HOSTNAME_RE.fullmatch(hostname):
        raise DeployError(
            f"Mail hostname `{raw}` is not a valid fully-qualified DNS hostname. "
            "Pass --hostname or set DMAIL_MAIL_HOSTNAME."
        )
    return hostname


def host_matches(hostname: str, pattern: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return hostname.endswith(suffix) and "." not in hostname[: -len(suffix)]
    return hostname == pattern


def run_openssl(args: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["openssl", *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    except FileNotFoundError as exc:
        raise DeployError("openssl is required but was not found in PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise DeployError("OpenSSL timed out while validating the certificate.") from exc


def read_pem(path: pathlib.Path, label: str) -> str:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise DeployError(f"Could not read {label} file {path}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DeployError(f"{label} file {path} is not valid PEM text.") from exc
    if not text.strip():
        raise DeployError(f"{label} file {path} is empty.")
    return text


def validate_certificate(
    cert_path: pathlib.Path, key_path: pathlib.Path, hostname: str
) -> dict[str, Any]:
    cert_pem = read_pem(cert_path, "Certificate")
    key_pem = read_pem(key_path, "Private key")
    if "-----BEGIN CERTIFICATE-----" not in cert_pem:
        raise DeployError("Certificate file does not contain a PEM CERTIFICATE block.")
    if "PRIVATE KEY" in cert_pem:
        raise DeployError("Certificate file must not contain a private key.")
    if "-----BEGIN CERTIFICATE-----" in key_pem:
        raise DeployError("Private key file must not contain a certificate.")
    if "ENCRYPTED" in key_pem or key_pem.count("-----BEGIN ") != 1:
        raise DeployError(
            "Private key must be exactly one unencrypted PEM private key "
            "(Stalwart does not accept encrypted private keys)."
        )
    if "PRIVATE KEY-----" not in key_pem:
        raise DeployError("Private key file does not contain a PEM private key block.")
    if len(cert_pem.encode("utf-8")) + len(key_pem.encode("utf-8")) > MAX_UPLOAD_BYTES:
        raise DeployError(
            f"Certificate and private key must be at most {MAX_UPLOAD_BYTES // 1024} KiB combined."
        )

    parsed = run_openssl(["x509", "-in", str(cert_path), "-noout"])
    if parsed.returncode != 0:
        raise DeployError("OpenSSL could not parse the certificate PEM file.")

    key_public = run_openssl(
        ["pkey", "-in", str(key_path), "-pubout", "-passin", "pass:"]
    )
    if key_public.returncode != 0 or "PUBLIC KEY" not in key_public.stdout:
        raise DeployError(
            "OpenSSL could not read the private key. Provide an unencrypted PEM private key."
        )
    cert_public = run_openssl(["x509", "-in", str(cert_path), "-pubkey", "-noout"])
    if cert_public.returncode != 0:
        raise DeployError("OpenSSL could not extract the public key from the certificate.")
    if "".join(cert_public.stdout.split()) != "".join(key_public.stdout.split()):
        raise DeployError("The private key does not match the certificate.")

    valid = run_openssl(["x509", "-in", str(cert_path), "-noout", "-checkend", "0"])
    if valid.returncode != 0:
        raise DeployError("The certificate has expired or is not yet valid for TLS use.")

    san_result = run_openssl(
        ["x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"]
    )
    names: list[str] = []
    if san_result.returncode == 0:
        names.extend(re.findall(r"DNS:([^,\s]+)", san_result.stdout))
    if not names:
        subject = run_openssl(
            [
                "x509",
                "-in",
                str(cert_path),
                "-noout",
                "-subject",
                "-nameopt",
                "multiline",
            ]
        )
        for line in subject.stdout.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip().lower() == "commonname" and value.strip():
                names.append(value.strip())
    names = sorted({name.strip().lower().rstrip(".") for name in names if name.strip()})
    if not any(host_matches(hostname, name) for name in names):
        found = ", ".join(names) if names else "none"
        raise DeployError(
            f"The certificate does not cover `{hostname}` (certificate DNS names: {found})."
        )

    return {"cert_pem": cert_pem, "key_pem": key_pem, "names": names}


class StalwartClient:
    def __init__(self, url: str, headers: dict[str, str], timeout: int = DEFAULT_TIMEOUT):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise DeployError("Stalwart URL must be an http:// or https:// base URL.")
        self.base = url.rstrip("/") + "/jmap/"
        self.headers = {
            "content-type": "application/json",
            "accept": "application/json",
            **headers,
        }
        self.timeout = timeout

    def call(self, method: str, arguments: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
            "methodCalls": [[method, arguments, "c0"]],
        }
        request = urllib.request.Request(
            self.base,
            data=json.dumps(payload).encode("utf-8"),
            headers=self.headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read()
        except urllib.error.HTTPError as exc:
            try:
                if exc.code in (401, 403):
                    raise AuthError(
                        "Stalwart rejected the management credentials (HTTP "
                        f"{exc.code}). Check DMAIL_STALWART_TOKEN in the env file or "
                        "the saved Stalwart admin credentials."
                    ) from exc
                detail = ""
                try:
                    error_body = json.loads(exc.read(2048).decode("utf-8", "replace"))
                    detail = str(
                        error_body.get("error") or error_body.get("detail") or ""
                    )
                except (ValueError, OSError):
                    detail = ""
                suffix = f": {detail[:200]}" if detail else ""
                raise DeployError(f"Stalwart API returned HTTP {exc.code}{suffix}") from exc
            finally:
                exc.close()
        except urllib.error.URLError as exc:
            raise DeployError(
                f"Could not reach Stalwart at {self.base}: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise DeployError(f"Stalwart request timed out at {self.base}.") from exc
        try:
            decoded = json.loads(body)
        except ValueError as exc:
            raise DeployError("Stalwart returned a non-JSON API response.") from exc
        responses = decoded.get("methodResponses")
        if not isinstance(responses, list) or not responses or not isinstance(responses[0], list):
            raise DeployError("Stalwart returned an unexpected JMAP response.")
        name, result = responses[0][0], responses[0][1]
        if name == "error":
            error_type = result.get("type") if isinstance(result, dict) else "error"
            description = (
                result.get("description") if isinstance(result, dict) else None
            )
            detail = f": {str(description)[:200]}" if description else ""
            raise DeployError(f"Stalwart rejected {method} ({error_type}){detail}")
        if not isinstance(result, dict):
            raise DeployError(f"Stalwart returned an unexpected {method} response.")
        return result


def auth_headers(env_values: dict[str, str], credentials_path: pathlib.Path) -> list[dict[str, str]]:
    options: list[dict[str, str]] = []
    token = env_values.get("DMAIL_STALWART_TOKEN", "").strip()
    if token:
        options.append({"authorization": f"Bearer {token}"})
    if credentials_path.is_file():
        try:
            credentials = json.loads(credentials_path.read_text(encoding="utf-8"))
            username = str(credentials.get("username", ""))
            password = str(credentials.get("password", ""))
        except (OSError, ValueError) as exc:
            if not options:
                raise DeployError(
                    f"Could not read Stalwart admin credentials {credentials_path}: {exc}"
                ) from exc
            username = password = ""
        if username and password:
            encoded = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode(
                "ascii"
            )
            options.append({"authorization": f"Basic {encoded}"})
    if not options:
        raise DeployError(
            "No Stalwart management credentials found. Set DMAIL_STALWART_TOKEN in "
            "the env file or provide --admin-credentials."
        )
    return options


def set_error_detail(result: dict[str, Any], key: str) -> str | None:
    value = result.get(key)
    if not isinstance(value, dict) or key not in value:
        return None
    error = value[key]
    if isinstance(error, dict):
        description = error.get("description") or error.get("type")
        if description:
            return str(description)[:200]
    return "rejected by Stalwart"


def certificate_names(item: dict[str, Any]) -> list[str]:
    names: list[str] = []
    raw = item.get("subjectAlternativeNames")
    if isinstance(raw, dict):
        names.extend(str(name) for name, enabled in raw.items() if enabled)
    elif isinstance(raw, list):
        names.extend(str(name) for name in raw)
    return sorted({name.lower().rstrip(".") for name in names if str(name).strip()})


def get_certificate_metadata(
    client: StalwartClient, certificate_id: str
) -> dict[str, Any]:
    result = client.call(
        "x:Certificate/get",
        {
            "ids": [certificate_id],
            "properties": [
                "id",
                "issuer",
                "notValidBefore",
                "notValidAfter",
                "subjectAlternativeNames",
            ],
        },
    )
    for item in result.get("list", []):
        if isinstance(item, dict) and item.get("id") == certificate_id:
            return item
    raise DeployError(f"Stalwart did not return certificate {certificate_id} after deploy.")


def certificate_already_deployed(
    client: StalwartClient,
    *,
    hostname: str,
    cert_pem: str,
    set_default: bool,
) -> str | None:
    """Return the secret-free certificate id when the same cert is active.

    ``--if-changed`` must not trust the local fingerprint alone: if Stalwart's
    data store was reset or restored without the certificate, the state file is
    stale and the certificate must be deployed again.
    """
    query = client.call("x:Certificate/query", {})
    ids = [str(value) for value in query.get("ids", [])]
    if not ids:
        return None
    fetched = client.call(
        "x:Certificate/get",
        {
            "ids": ids,
            "properties": ["id", "certificate", "subjectAlternativeNames"],
        },
    )
    expected = state_fingerprint(cert_pem)
    default_id: str | None = None
    if set_default:
        settings_result = client.call("x:SystemSettings/get", {"ids": ["singleton"]})
        for item in settings_result.get("list", []):
            if isinstance(item, dict) and item.get("id") == "singleton":
                raw_default = item.get("defaultCertificateId")
                if isinstance(raw_default, str) and raw_default:
                    default_id = raw_default
    for item in fetched.get("list", []):
        if not isinstance(item, dict):
            continue
        raw_certificate = item.get("certificate")
        value = (
            raw_certificate.get("value")
            if isinstance(raw_certificate, dict)
            else None
        )
        if not isinstance(value, str) or state_fingerprint(value) != expected:
            continue
        if not any(
            host_matches(hostname, name) for name in certificate_names(item)
        ):
            continue
        certificate_id = str(item.get("id", ""))
        if not certificate_id:
            continue
        if set_default and default_id != certificate_id:
            continue
        return certificate_id
    return None


def deploy_certificate(
    client: StalwartClient,
    *,
    hostname: str,
    cert_pem: str,
    key_pem: str,
    set_default: bool,
) -> dict[str, Any]:
    query = client.call("x:Certificate/query", {})
    ids = [str(value) for value in query.get("ids", [])]
    existing: list[dict[str, Any]] = []
    if ids:
        fetched = client.call(
            "x:Certificate/get",
            {"ids": ids, "properties": ["id", "subjectAlternativeNames"]},
        )
        existing = [item for item in fetched.get("list", []) if isinstance(item, dict)]

    settings_result = client.call("x:SystemSettings/get", {"ids": ["singleton"]})
    default_id: str | None = None
    for item in settings_result.get("list", []):
        if isinstance(item, dict) and item.get("id") == "singleton":
            raw_default = item.get("defaultCertificateId")
            if isinstance(raw_default, str) and raw_default:
                default_id = raw_default

    matching = [
        item
        for item in existing
        if any(host_matches(hostname, name) for name in certificate_names(item))
    ]
    target_id: str | None = None
    if matching:
        ids_only = [str(item.get("id")) for item in matching]
        if default_id in ids_only:
            target_id = default_id
        else:
            target_id = sorted(ids_only)[0]

    fields = {
        "certificate": {"@type": "Text", "value": cert_pem},
        "privateKey": {"@type": "Text", "secret": key_pem},
    }
    if target_id is not None:
        action = "updated"
        result = client.call("x:Certificate/set", {"update": {target_id: fields}})
        failure = set_error_detail(result, "notUpdated")
        if failure:
            raise DeployError(f"Stalwart rejected the certificate update: {failure}")
        if target_id not in result.get("updated", {}):
            raise DeployError("Stalwart did not confirm the certificate update.")
        certificate_id = target_id
    else:
        action = "created"
        result = client.call("x:Certificate/set", {"create": {"deploy": fields}})
        failure = set_error_detail(result, "notCreated")
        if failure:
            raise DeployError(f"Stalwart rejected the certificate: {failure}")
        created = result.get("created", {}).get("deploy", {})
        certificate_id = str(created.get("id", ""))
        if not certificate_id:
            raise DeployError("Stalwart did not return the new certificate id.")

    default_updated = False
    if set_default and default_id != certificate_id:
        updated = client.call(
            "x:SystemSettings/set",
            {"update": {"singleton": {"defaultCertificateId": certificate_id}}},
        )
        failure = set_error_detail(updated, "notUpdated")
        if failure:
            raise DeployError(f"Stalwart rejected the default certificate setting: {failure}")
        if "singleton" not in updated.get("updated", {}):
            raise DeployError("Stalwart did not confirm the default certificate setting.")
        default_updated = True

    reload_result = client.call(
        "x:Action/set",
        {"create": {"reload": {"@type": "ReloadTlsCertificates"}}},
    )
    failure = set_error_detail(reload_result, "notCreated")
    if failure:
        raise DeployError(f"Stalwart rejected ReloadTlsCertificates: {failure}")
    if "reload" not in reload_result.get("created", {}):
        raise DeployError("Stalwart did not confirm ReloadTlsCertificates.")

    metadata = get_certificate_metadata(client, certificate_id)
    return {
        "hostname": hostname,
        "certificate_id": certificate_id,
        "action": action,
        "default_certificate_updated": default_updated,
        "reloaded": True,
        "not_valid_after": metadata.get("notValidAfter"),
        "issuer": metadata.get("issuer"),
        "subject_alternative_names": certificate_names(metadata),
    }


def state_fingerprint(cert_pem: str) -> str:
    return hashlib.sha256(cert_pem.encode("utf-8")).hexdigest()


def read_state(path: pathlib.Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def write_state(path: pathlib.Path, fingerprint: str) -> None:
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".cert-deploy-", dir=path.parent)
        try:
            os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(fingerprint + "\n")
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise DeployError(f"Could not write state file {path}: {exc}") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Validate a TLS certificate/key pair and deploy it to Stalwart, "
            "select it as the default certificate, and reload TLS certificates."
        )
    )
    parser.add_argument("--cert", required=True, type=pathlib.Path)
    parser.add_argument("--key", required=True, type=pathlib.Path)
    parser.add_argument(
        "--hostname",
        help="Mail hostname the certificate must cover (default: DMAIL_MAIL_HOSTNAME from env file).",
    )
    parser.add_argument(
        "--env-file",
        type=pathlib.Path,
        default=pathlib.Path(os.environ.get("DMAIL_ENV_FILE", ROOT / ".env")),
        help="Dmail environment file (default: .env or DMAIL_ENV_FILE).",
    )
    parser.add_argument(
        "--stalwart-url",
        help="Stalwart management base URL (default: http://127.0.0.1:<STALWART_HTTP_PORT>).",
    )
    parser.add_argument(
        "--admin-credentials",
        type=pathlib.Path,
        help="Stalwart admin JSON credentials fallback (default: secrets/stalwart-admin.json).",
    )
    parser.add_argument(
        "--if-changed",
        action="store_true",
        help="Skip API calls when the certificate fingerprint matches the state file.",
    )
    parser.add_argument(
        "--state-file",
        type=pathlib.Path,
        help="Fingerprint state file for --if-changed (default: run/cert-deploy-<hostname>.sha256).",
    )
    parser.add_argument(
        "--no-set-default",
        action="store_true",
        help="Do not set SystemSettings.defaultCertificateId to the deployed certificate.",
    )
    parser.add_argument("--json", action="store_true", help="Print a JSON result.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        env_values = parse_env_file(args.env_file)
        hostname = normalize_hostname(
            args.hostname or env_values.get("DMAIL_MAIL_HOSTNAME", "")
        )
        validated = validate_certificate(args.cert, args.key, hostname)
        fingerprint = state_fingerprint(validated["cert_pem"])
        state_path = args.state_file
        if args.if_changed and state_path is None:
            state_path = ROOT / "run" / f"cert-deploy-{hostname}.sha256"
        state_matches = bool(
            args.if_changed
            and state_path is not None
            and read_state(state_path) == fingerprint
        )

        if args.stalwart_url:
            url = args.stalwart_url
        else:
            port = env_values.get("STALWART_HTTP_PORT", "8081").strip() or "8081"
            if not port.isdigit() or not (0 < int(port) < 65536):
                raise DeployError("STALWART_HTTP_PORT in the env file is not a valid port.")
            url = f"http://127.0.0.1:{port}"
        credentials_path = args.admin_credentials or (ROOT / "secrets" / "stalwart-admin.json")

        last_auth_error: AuthError | None = None
        if state_matches and state_path is not None:
            for headers in auth_headers(env_values, credentials_path):
                client = StalwartClient(url, headers)
                try:
                    existing_id = certificate_already_deployed(
                        client,
                        hostname=hostname,
                        cert_pem=validated["cert_pem"],
                        set_default=not args.no_set_default,
                    )
                except AuthError as exc:
                    last_auth_error = exc
                    continue
                except DeployError:
                    existing_id = None
                if existing_id:
                    payload = {
                        "hostname": hostname,
                        "unchanged": True,
                        "skipped": True,
                        "verified": True,
                        "certificate_id": existing_id,
                    }
                    if args.json:
                        print(json.dumps(payload, indent=2, sort_keys=True))
                    else:
                        print(
                            f"Certificate for {hostname} is unchanged and still deployed; "
                            "skipping Stalwart deploy."
                        )
                    return 0
                break

        result: dict[str, Any] | None = None
        for headers in auth_headers(env_values, credentials_path):
            client = StalwartClient(url, headers)
            try:
                result = deploy_certificate(
                    client,
                    hostname=hostname,
                    cert_pem=validated["cert_pem"],
                    key_pem=validated["key_pem"],
                    set_default=not args.no_set_default,
                )
                break
            except AuthError as exc:
                last_auth_error = exc
        if result is None:
            raise last_auth_error or DeployError("Stalwart authentication failed.")

        if args.if_changed and state_path is not None:
            write_state(state_path, fingerprint)

        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            default_note = (
                "set as default certificate"
                if result["default_certificate_updated"]
                else "default certificate unchanged"
            )
            expires = result.get("not_valid_after") or "unknown expiry"
            print(
                f"Deployed TLS certificate for {hostname} to Stalwart "
                f"({result['action']}, id {result['certificate_id']}, {default_note}, "
                f"expires {expires}); TLS certificates reloaded."
            )
        return 0
    except DeployError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
