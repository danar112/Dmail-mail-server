#!/usr/bin/env python3
"""Regression tests for installation rules discovered on real CloudPanel hosts."""

from __future__ import annotations

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class InstallRulesTests(unittest.TestCase):
    def test_cpu_build_and_node_heap_limits_are_unchanged(self) -> None:
        setup = (ROOT / "scripts/setup.sh").read_text()
        cpu_expectations = (
            'if (( memory_kb > 0 && memory_kb < 2048 * 1024 )); then\n    warn "Less than 2 GB RAM detected; source builds may run out of memory. Use a 2 GB swap file or the default prebuilt image."',
            "elif (( memory_kb > 0 && memory_kb < 2048 * 1024 )); then\n    export DMAIL_BUILD_JOBS=1",
            "elif (( cpu_cores > 6 )); then\n    info \"CPU cores: $cpu_cores (>6); source build uses full Cargo parallelism\"",
            "else\n    if (( cpu_cores <= 2 )); then\n      build_jobs=1\n    elif (( cpu_cores <= 4 )); then\n      build_jobs=2\n    else\n      build_jobs=3\n    fi\n    export DMAIL_BUILD_JOBS=\"$build_jobs\"",
            'export DMAIL_NODE_MAX_OLD_SPACE_MB=512',
        )
        for expected in cpu_expectations:
            self.assertIn(expected, setup)
        preflight = (ROOT / "scripts/preflight.sh").read_text()
        self.assertIn(
            "if (( cpu_cores > 6 )); then\n    ok \"CPU: ${cpu_cores} cores (>6). Default setup pulls the prebuilt image; source builds use full Cargo parallelism.\"",
            preflight,
        )
        self.assertIn(
            "ok \"CPU: ${cpu_cores} cores (<=6). Default setup pulls the prebuilt image; source builds are CPU-limited automatically.\"",
            preflight,
        )
        dockerfile = (ROOT / "Dockerfile").read_text()
        for expected in (
            "ARG NODE_MAX_OLD_SPACE_MB=1024",
            "ARG CARGO_BUILD_JOBS",
            'if [ -n "${CARGO_BUILD_JOBS:-}" ]; then',
            'cargo build --release --locked --jobs "$CARGO_BUILD_JOBS" -p dmail-server',
        ):
            self.assertIn(expected, dockerfile)
        docs = (ROOT / "docs/INSTALL.md").read_text()
        for text in (
            "1 job on 1–2 cores or under 2 GB RAM, 2 jobs on 3–4 cores, and 3 jobs on 5–6 cores",
            "hosts with more than 6 cores use full parallelism",
            "web build caps Node's heap at 1024 MB by default (512 MB under 2 GB RAM)",
        ):
            self.assertIn(text, docs)

    def test_loopback_ports_auto_select_and_optional_ports_are_loopback_only(self) -> None:
        setup = (ROOT / "scripts/setup.sh").read_text()
        for token in (
            'select_ports.py" --check "$DMAIL_HTTP_PORT"',
            "selected DMAIL_HTTP_PORT=$chosen_port for Dmail",
            "--start 18080 --end 18999 --exclude",
            "selected STALWART_HTTP_PORT=$chosen_port for Stalwart",
            "STALWART_POP3S_BIND=\"${STALWART_POP3S_BIND:-127.0.0.1}\"",
            "STALWART_SIEVE_BIND=\"${STALWART_SIEVE_BIND:-127.0.0.1}\"",
            "STALWART_HOSTNAME=\"$DMAIL_MAIL_HOSTNAME\"",
            "x:SystemSettings/set",
            "defaultHostname",
            "hostname_changed",
        ):
            self.assertIn(token, setup)
        compose = (ROOT / "compose.yaml").read_text()
        self.assertIn(
            "${STALWART_POP3S_BIND:-127.0.0.1}:${STALWART_POP3S_PORT:-995}:995",
            compose,
        )
        self.assertIn(
            "${STALWART_SIEVE_BIND:-127.0.0.1}:${STALWART_SIEVE_PORT:-4190}:4190",
            compose,
        )
        self.assertIn("Host loopback port for Dmail (default: 8080;", setup)

    def test_cloudpanel_guide_covers_runtime_findings(self) -> None:
        cloudpanel = (ROOT / "deploy/cloudpanel/README.md").read_text()
        for token in (
            "clpctl site:add:reverse-proxy",
            "client_max_body_size 32m;",
            'proxy_set_header Connection "";',
            "proxy_buffering off;",
            "proxy_cache off;",
            "clpctl lets-encrypt:install:certificate",
            "deploy-stalwart-cert.sh",
            "resolvectl flush-caches",
            "compose.yaml restart dmail",
            "ufw allow 80/tcp",
            "ufw allow 443/tcp",
            "DOCKER-USER",
            "systemctl disable --now postfix",
            "postqueue -p",
            "clpctl site:delete --domainName=<mail-host>",
        ):
            self.assertIn(token, cloudpanel)
        template = (ROOT / "deploy/cloudpanel/nginx.conf").read_text()
        for token in (
            "server_name mail.example.com;",
            "proxy_pass http://127.0.0.1:18080;",
            "client_max_body_size 32m;",
            'proxy_set_header Connection "";',
            "proxy_buffering off;",
            "proxy_cache off;",
            "proxy_http_version 1.1;",
        ):
            self.assertIn(token, template)
        deploy_readme = (ROOT / "deploy/README.md").read_text()
        self.assertIn("cloudpanel/README.md", deploy_readme)
        install = (ROOT / "docs/INSTALL.md").read_text()
        self.assertIn("cloudpanel/README.md", install)
        self.assertIn("validated on a real Ubuntu 26.04 + CloudPanel server", install)


if __name__ == "__main__":
    unittest.main()
