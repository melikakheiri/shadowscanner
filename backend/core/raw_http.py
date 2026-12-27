"""
کلاینت HTTP/1.1 خام روی سوکت — فقط برای تحلیل‌گر Request Smuggling.

چرا httpx کافی نیست: برای فرستادن هدرهای متناقض (Content-Length + Transfer-Encoding)
باید بایت‌های خام ارسال شوند و پاسخ‌ها روی **همان اتصال** به ترتیب خوانده شوند.

محدوده: فقط به میزبان/پورت همان ScopeGuard اسکن وصل می‌شود (هیچ مقصد دیگری نیست).
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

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
    def __init__(self, host: str, port: int, tls: bool = False, timeout: float = 6.0) -> None:
        self.host, self.port, self.tls, self.timeout = host, port, tls, timeout
        self.sock: socket.socket | None = None

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock

    def send(self, raw: bytes) -> None:
        self.sock.sendall(raw)

    def read_response(self, timeout: float | None = None) -> RawResponse | None:
        """یک پاسخ HTTP را می‌خواند (تا سقف حجم؛ با timeout). در timeout یا بسته‌شدن None."""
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
                except (socket.timeout, TimeoutError):
                    pass
        except (socket.timeout, TimeoutError):
            return None
        status_line = headers.split("\r\n", 1)[0]
        try:
            status = int(status_line.split(" ")[1])
        except (IndexError, ValueError):
            status = 0
        return RawResponse(status=status, headers=headers, body=body.decode("latin-1"), raw=(headers + "\r\n\r\n" + body.decode("latin-1")))

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def _content_length(headers: str) -> int | None:
    for line in headers.split("\r\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-length":
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None
