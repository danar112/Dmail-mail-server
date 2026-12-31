#!/usr/bin/env python3
"""Check loopback port availability and select free ports for setup.sh.

Used when a fresh CloudPanel host already has Nginx on 8080/8081 or another
service occupies the configured Dmail/Stalwart loopback ports.
"""

from __future__ import annotations

import argparse
import errno
import socket
import sys


def port_available(port: int, host: str = "127.0.0.1") -> bool:
    if not 1 <= port <= 65535:
        return False
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    probe_host = "::1" if ":" in host else "127.0.0.1"
    # First probe an existing listener; this catches services bound to a
    # wildcard address even on platforms where SO_REUSEADDR permits a bind.
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.2)
            if probe.connect_ex((probe_host, port)) == 0:
                return False
    except OSError:
        pass
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.bind((host, port))
            sock.listen(1)
            return True
    except OSError as exc:
        if exc.errno in (errno.EADDRINUSE, errno.EACCES, errno.EADDRNOTAVAIL):
            return False
        return False


def select_free_port(
    start: int,
    end: int,
    *,
    exclude: set[int] | None = None,
    host: str = "127.0.0.1",
) -> int | None:
    if start > end:
        raise ValueError("start port must be <= end port")
    blocked = exclude or set()
    for port in range(start, end + 1):
        if port in blocked:
            continue
        if port_available(port, host):
            return port
    return None


def parse_excludes(values: list[str]) -> set[int]:
    excluded: set[int] = set()
    for value in values:
        for item in value.split(","):
            item = item.strip()
            if not item:
                continue
            port = int(item)
            if not 1 <= port <= 65535:
                raise ValueError(f"invalid excluded port `{item}`")
            excluded.add(port)
    return excluded


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", type=int, metavar="PORT")
    group.add_argument("--select", action="store_true")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--start", type=int, default=18080)
    parser.add_argument("--end", type=int, default=18999)
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PORT[,PORT...]",
        help="port(s) already selected for another service",
    )
    args = parser.parse_args(argv)
    try:
        if args.check is not None:
            if not 1 <= args.check <= 65535:
                print(f"invalid port {args.check}", file=sys.stderr)
                return 2
            return 0 if port_available(args.check, args.host) else 1
        excluded = parse_excludes(args.exclude)
        port = select_free_port(args.start, args.end, exclude=excluded, host=args.host)
        if port is None:
            print("no free loopback port found in range", file=sys.stderr)
            return 1
        print(port)
        return 0
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
