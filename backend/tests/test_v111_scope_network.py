"""Tests for v1.1.1 Priority 5: ScopeGuard DNS/IP policy, TOCTOU-safe connections & raw sockets.

All real socket traffic is local loopback fixtures on 127.0.0.1 only (no external connections).
"""

from __future__ import annotations

import http.server
import ipaddress
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from analyzers.tls_analyzer import tls_handshake  # noqa: E402
from core.network_policy import (  # noqa: E402
    NetworkAccessPolicy,
    ScopedNetworkBackend,
    canonicalize_ip_literal,
)
from core.raw_http import RawConnection  # noqa: E402
from core.scan_policy import ScopeGuard, ScopeViolation, get_scan_profile  # noqa: E402
from core.scoped_http import RedirectLimitExceeded, ScopedHTTPClient  # noqa: E402


def _start_local_server(handler_cls):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


class IPPolicyUnitTests(unittest.TestCase):
    def test_allowed_public_test_addresses(self) -> None:
        policy = NetworkAccessPolicy()
        self.assertEqual(
            policy.validate_ips(["93.184.216.34", "2001:4860:4860::8888"]),
            [ipaddress.ip_address("93.184.216.34"), ipaddress.ip_address("2001:4860:4860::8888")],
        )

    def test_loopback_private_linklocal_unspecified_multicast_rejected(self) -> None:
        policy = NetworkAccessPolicy()
        for bad in (
            "127.0.0.1", "127.0.0.2", "::1",
            "10.0.0.1", "172.16.5.4", "192.168.1.50",
            "fd00::1", "fc00::99", "fd12:3456::abcd",
            "169.254.169.254", "169.254.0.1", "fe80::1",
            "0.0.0.0", "::",
            "224.0.0.1", "ff02::1",
            "100.64.0.1",
        ):
            with self.assertRaises(ScopeViolation, msg=bad):
                policy.validate_ip(bad)

    def test_ipv4_mapped_ipv6_bypass_rejected(self) -> None:
        self.assertFalse(ipaddress.ip_address("::ffff:127.0.0.1").is_loopback)
        policy = NetworkAccessPolicy()
        for bad in ("::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254", "::ffff:192.168.1.1"):
            with self.assertRaises(ScopeViolation):
                policy.validate_ip(bad)

    def test_alternative_ip_representations_and_trailing_dots(self) -> None:
        self.assertEqual(str(canonicalize_ip_literal("2130706433")), "127.0.0.1")
        self.assertEqual(str(canonicalize_ip_literal("0x7f000001")), "127.0.0.1")
        self.assertEqual(str(canonicalize_ip_literal("017700000001")), "127.0.0.1")
        self.assertEqual(str(canonicalize_ip_literal("127.1")), "127.0.0.1")

        policy = NetworkAccessPolicy()
        for alt in ("2130706433", "0x7f000001", "017700000001", "127.1"):
            with self.assertRaises(ScopeViolation):
                policy.validate_ip(alt)

        s = ScopeGuard.from_target("http://2130706433:8080/", network_policy=NetworkAccessPolicy(allow_loopback=True))
        self.assertEqual(s.host, "127.0.0.1")
        sd = ScopeGuard.from_target("http://Example.COM.:8080/")
        self.assertEqual(sd.host, "example.com")

    def test_scopeguard_syntactic_checks_not_weakened(self) -> None:
        s = ScopeGuard.from_target("https://secure.example.com:8443/app", {"allowed_path_prefixes": ["/app"]})
        self.assertEqual(s.validate_url("https://secure.example.com:8443/app/users?id=1"), "https://secure.example.com:8443/app/users?id=1")
        for bad in (
            "http://secure.example.com:8443/app",
            "https://secure.example.com:443/app",
            "https://other.example.com:8443/app",
            "https://secure.example.com:8443/other",
            "https://secure.example.com:8443/app/../secret",
            "https://user:pw@secure.example.com:8443/app",
            "ftp://secure.example.com:8443/app",
        ):
            with self.assertRaises(ScopeViolation, msg=bad):
                s.validate_url(bad)


class ScopedConnectionTests(unittest.IsolatedAsyncioTestCase):
    async def test_domain_scope_loopback_resolution_blocked_by_default_policy(self) -> None:
        scope = ScopeGuard.from_target("http://public-lab.test:8080/", {"allowed_path_prefixes": ["/"]})
        resolver = mock.Mock(return_value=["127.0.0.1"])
        profile = get_scan_profile({"profile": "safe"})
        async with ScopedHTTPClient(scope, profile, dns_resolver=resolver) as client:
            with self.assertRaises(ScopeViolation):
                await client.get("http://public-lab.test:8080/path")
            self.assertEqual(client.requests_sent, 0)
        self.assertEqual(resolver.call_count, 1)

    async def test_domain_scope_private_resolution_blocked_by_default_policy(self) -> None:
        for private_ip in ("10.0.0.5", "172.16.10.1", "192.168.1.99", "fd00::123"):
            scope = ScopeGuard.from_target("http://private-via-dns.test:8080/", {"allowed_path_prefixes": ["/"]})
            resolver = mock.Mock(return_value=[private_ip])
            profile = get_scan_profile({"profile": "safe"})
            async with ScopedHTTPClient(scope, profile, dns_resolver=resolver) as client:
                with self.assertRaises(ScopeViolation):
                    await client.get("http://private-via-dns.test:8080/path")

    async def test_dns_multiple_addresses_fail_closed(self) -> None:
        policy = NetworkAccessPolicy()
        with self.assertRaises(ScopeViolation):
            policy.validate_ips(["93.184.216.34", "10.0.0.8"])
        with self.assertRaises(ScopeViolation):
            policy.validate_ips(["93.184.216.34", "127.0.0.1"])
        with self.assertRaises(ScopeViolation):
            policy.validate_ips([])

    async def test_dns_rebinding_toctou_simulation_single_resolution_and_ip_connect(self) -> None:
        resolver = mock.Mock(side_effect=[["93.184.216.34"], ["127.0.0.1"]])
        fake_stream = object()

        class FakeInner:
            def __init__(self):
                self.calls = []

            async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                self.calls.append((host, port))
                return fake_stream

        inner_real = FakeInner()
        backend = ScopedNetworkBackend(
            NetworkAccessPolicy(),
            dns_resolver=resolver,
            inner_backend=inner_real,
        )
        stream = await backend.connect_tcp("rebind-target.test", 80)
        self.assertIs(stream, fake_stream)
        self.assertEqual(backend.connected_ips, ["93.184.216.34"])
        self.assertEqual(inner_real.calls, [("93.184.216.34", 80)])
        self.assertEqual(resolver.call_count, 1)

    async def test_real_loopback_fixture_connect_with_pinned_policy_and_host_header(self) -> None:
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.headers.get("Host", ""))
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"local-ok")

            def log_message(self, *args):
                pass

        server, port = _start_local_server(Handler)
        try:
            scope = ScopeGuard.from_target(
                f"http://looplab.test:{port}/",
                {"allowed_path_prefixes": ["/"]},
                network_policy=NetworkAccessPolicy(allow_loopback=True),
            )
            resolver = mock.Mock(return_value=["127.0.0.1"])
            profile = get_scan_profile({"profile": "safe"})
            async with ScopedHTTPClient(scope, profile, dns_resolver=resolver, timeout=5.0) as client:
                resp = await client.get(f"http://looplab.test:{port}/ping")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.text, "local-ok")
                self.assertEqual(client.requests_sent, 1)
            self.assertEqual(hits, [f"looplab.test:{port}"])
            self.assertEqual(resolver.call_count, 1)
        finally:
            server.shutdown()
            server.server_close()

    async def test_redirect_to_out_of_scope_hostname_and_private_blocked_real_fixture(self) -> None:
        targets = {}

        class Handler1(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/redirect-private"):
                    self.send_response(302)
                    self.send_header("Location", "http://10.0.0.1:8080/secret")
                    self.end_headers()
                    return
                if self.path.startswith("/redirect-out"):
                    self.send_response(302)
                    self.send_header("Location", "http://evil-outside.test/hit")
                    self.end_headers()
                    return
                if self.path.startswith("/redirect-other-local-port"):
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{targets['port2']}/should-not-be-hit")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):
                pass

        s1, port1 = _start_local_server(Handler1)
        s2, port2 = _start_local_server(Handler1)
        targets["port2"] = port2
        try:
            scope = ScopeGuard.from_target(f"http://127.0.0.1:{port1}/", {"allowed_path_prefixes": ["/"]})
            profile = get_scan_profile({"profile": "safe"})
            async with ScopedHTTPClient(scope, profile, timeout=3.0) as client:
                for path in ("/redirect-private", "/redirect-out", "/redirect-other-local-port"):
                    with self.assertRaises(ScopeViolation, msg=path):
                        await client.get(f"http://127.0.0.1:{port1}{path}")
        finally:
            s1.shutdown()
            s1.server_close()
            s2.shutdown()
            s2.server_close()

    async def test_redirect_chain_limit_still_enforced(self) -> None:
        class HandlerChain(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                n = int(self.path.strip("/").split("/")[-1])
                self.send_response(302)
                self.send_header("Location", f"/step/{n + 1}")
                self.end_headers()

            def log_message(self, *args):
                pass

        s, port = _start_local_server(HandlerChain)
        try:
            scope = ScopeGuard.from_target(f"http://127.0.0.1:{port}/", {"allowed_path_prefixes": ["/"]})
            profile = get_scan_profile({"profile": "safe"})
            async with ScopedHTTPClient(scope, profile, timeout=3.0) as client:
                with self.assertRaises(RedirectLimitExceeded):
                    await client.get(f"http://127.0.0.1:{port}/step/0")
        finally:
            s.shutdown()
            s.server_close()

    async def test_explicit_strict_policy_blocks_loopback_even_for_loopback_url(self) -> None:
        scope = ScopeGuard.from_target(
            "http://127.0.0.1:18099/",
            {"allowed_path_prefixes": ["/"]},
            network_policy=NetworkAccessPolicy(),
        )
        profile = get_scan_profile({"profile": "safe"})
        async with ScopedHTTPClient(scope, profile, timeout=2.0) as client:
            with self.assertRaises(ScopeViolation):
                await client.get("http://127.0.0.1:18099/")


class RawSocketScopeTests(unittest.TestCase):
    def test_raw_socket_to_private_or_loopback_blocked_without_opening_socket(self) -> None:
        with mock.patch.object(socket.socket, "connect") as m_connect:
            for host, pol in (
                ("10.0.0.1", NetworkAccessPolicy()),
                ("192.168.1.1", NetworkAccessPolicy()),
                ("127.0.0.1", NetworkAccessPolicy()),
            ):
                conn = RawConnection(host, 8080, timeout=1.0, network_policy=pol)
                with self.assertRaises(ScopeViolation):
                    conn.connect()
                self.assertIsNone(conn.sock)
            m_connect.assert_not_called()

    def test_raw_socket_enforces_scope_host_and_port(self) -> None:
        scope = ScopeGuard.from_target("http://127.0.0.1:18080/", {"allowed_path_prefixes": ["/"]})
        with mock.patch.object(socket.socket, "connect") as m_connect:
            with self.assertRaises(ScopeViolation):
                RawConnection("127.0.0.1", 9999, timeout=1.0, scope=scope).connect()
            with self.assertRaises(ScopeViolation):
                RawConnection("other-domain.test", 18080, timeout=1.0, scope=scope).connect()
            m_connect.assert_not_called()

    def test_raw_socket_connects_to_validated_ip(self) -> None:
        policy = NetworkAccessPolicy(allow_loopback=True)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]
        try:
            resolver = mock.Mock(return_value=["127.0.0.1"])
            conn = RawConnection("raw-local.test", port, timeout=2.0, network_policy=policy, dns_resolver=resolver)
            conn.connect()
            try:
                self.assertIsNotNone(conn.sock)
                self.assertEqual(resolver.call_count, 1)
                self.assertEqual(conn.sock.getpeername(), ("127.0.0.1", port))
            finally:
                conn.close()
        finally:
            srv.close()

    def test_tls_handshake_raw_socket_respects_policy(self) -> None:
        with mock.patch.object(socket.socket, "connect") as m_connect:
            with self.assertRaises(ScopeViolation):
                tls_handshake("169.254.169.254", 443, 1.0, False, policy=NetworkAccessPolicy())
            m_connect.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
