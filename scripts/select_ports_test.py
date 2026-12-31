#!/usr/bin/env python3
"""Unit tests for the loopback port selection helper."""

from __future__ import annotations

import contextlib
import io
import pathlib
import socket
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import select_ports


def bind_free_port(host: str = "127.0.0.1") -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, 0))
    sock.listen(1)
    return sock, sock.getsockname()[1]


class SelectPortsTests(unittest.TestCase):
    def test_detects_occupied_and_free_ports(self) -> None:
        sock, port = bind_free_port()
        try:
            self.assertFalse(select_ports.port_available(port))
        finally:
            sock.close()
        self.assertTrue(select_ports.port_available(port))

    def test_selects_free_port_and_respects_excludes(self) -> None:
        blocker, occupied = bind_free_port()
        try:
            # Find an occupied port and ensure selection skips it and excluded values.
            selected = select_ports.select_free_port(
                occupied, occupied + 20, exclude={occupied + 1}
            )
            self.assertIsNotNone(selected)
            self.assertNotEqual(selected, occupied)
            self.assertNotEqual(selected, occupied + 1)
            self.assertTrue(select_ports.port_available(selected))
            self.assertIsNone(select_ports.select_free_port(occupied, occupied))
        finally:
            blocker.close()
        with self.assertRaises(ValueError):
            select_ports.select_free_port(20000, 19000)
        self.assertIsNone(select_ports.select_free_port(1, 1, exclude={1}))

    def test_parses_exclude_lists_and_validates_ranges(self) -> None:
        self.assertEqual(select_ports.parse_excludes(["18080,18081", "18082"]), {18080, 18081, 18082})
        self.assertEqual(select_ports.parse_excludes([" "]), set())
        with self.assertRaises(ValueError):
            select_ports.parse_excludes(["0"])
        with self.assertRaises(ValueError):
            select_ports.parse_excludes(["nope"])

    def test_cli_check_and_select(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(select_ports.main(["--check", "65535"]), 0)
        sock, port = bind_free_port()
        try:
            self.assertEqual(select_ports.main(["--check", str(port)]), 1)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = select_ports.main(
                    ["--select", "--start", str(port), "--end", str(port + 20)]
                )
            self.assertEqual(code, 0)
            selected = int(stdout.getvalue().strip())
            self.assertNotEqual(selected, port)
            self.assertTrue(select_ports.port_available(selected))
        finally:
            sock.close()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(select_ports.main(["--check", "0"]), 2)
            self.assertEqual(select_ports.main(["--select", "--start", "19000", "--end", "18000"]), 2)


if __name__ == "__main__":
    unittest.main()
