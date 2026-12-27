"""کلاینت HTTP/1.1 خام روی سوکت — با کنترل ScopeGuard و NetworkAccessPolicy (v1.1.1)."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

from core.network_policy import (
    NetworkAccessPolicy,
    Resolver,
    connect_validated_socket,
    default_policy_for_host,
)

MAX_RESPONSE = 64_000
IDLE_TIMEOUT = 1.5


@dataclass
class RawResponse:
    status: int
    headers: str
    body: str
    raw: str

    @property
    def text(self) -> str:
        return self.raw


class RawConnection:
    def __init__(
        self,
        host: str,
        port: int,
        tls: bool = False,
        timeout: float = 6.0,
        *,
        scope=None,
        network_policy: NetworkAccessPolicy | None = None,
        dns_resolver: Resolver | None = None,
    ) -> None:
        self.host, self.port, self.tls, self.timeout = host, port, tls, timeout
        self.scope = scope
        self.network_policy = network_policy
        self.dns_resolver = dns_resolver
        self.sock: socket.socket | None = None

    def connect(self) -> None:
        if self.scope is not None:
            self.scope.validate_raw_destination(self.host, self.port, tls=self.tls)

        policy = self.network_policy
        if policy is None:
            policy = self.scope.effective_network_policy() if self.scope is not None else default_policy_for_host(self.host)

        raw_sock = connect_validated_socket(
            self.host,
            self.port,
            policy,
            timeout=self.timeout,
            dns_resolver=self.dns_resolver,
        )
        sock = raw_sock
        try:
            if self.tls:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise
        self.sock = sock

    def send(self, raw: bytes) -> None:
        self.sock.sendall(raw)

    def read_response(self, timeout: float | None = None) -> RawResponse | None:
        self.sock.settimeout(timeout or self.timeout)
        data = b""
        try:
            while b"\r\n\r\n" not in data and len(data) < MAX_RESPONSE:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            headers = head.decode("latin-1")
            body = rest
            content_length = _content_length(headers)
            if content_length is not None:
                while len(body) < content_length and len(body) < MAX_RESPONSE:
                    chunk = self.sock.recv(4096)
                    if not chunk:
                        break
                    body += chunk
                body = body[:content_length]
            else:
                self.sock.settimeout(IDLE_TIMEOUT)
                try:
                    while len(body) < MAX_RESPONSE:
                        chunk = self.sock.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                except TimeoutError:
                    pass
        except TimeoutError:
            return None
        status_line = headers.split("\r\n", 1)[0]
        try:
            status = int(status_line.split(" ")[1])
        except (IndexError, ValueError):
            status = 0
        return RawResponse(status=status, headers=headers, body=body.decode("latin-1"), raw=(headers + "\r\n\r\n" + body.decode("latin-1")))

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
        self.sock = None


def _content_length(headers: str) -> int | None:
    for line in headers.split("\r\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-length":
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None
