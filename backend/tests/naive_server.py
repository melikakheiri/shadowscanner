"""
سرور HTTP/1.1 عمداً ناامن برای تست Request Smuggling — فقط برای آزمایشگاه.

رفتار: هدر Transfer-Encoding را نادیده می‌گیرد و طول بدنه را فقط از Content-Length
می‌خواند؛ بایت‌های باقی‌مانده را مثل «درخواست بعدی» روی همان اتصال تفسیر می‌کند
(دقیقاً رفتار یک front-end که TE را نمی‌شناسد و باقی‌مانده را به back-end پاس می‌دهد).
"""

from __future__ import annotations

import asyncio
import re
import threading

CL_RE = re.compile(r"(?im)^content-length:\s*(\d+)")


def _response(status: str, body: bytes) -> bytes:
    return (
        f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n".encode()
        + body
    )


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, ConnectionResetError):
                break
            text = head.decode("latin-1")
            if re.search(r"(?im)^upgrade:\s*h2c", text):
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
                await writer.drain()
                break
            match = CL_RE.search(text)
            body = b""
            if match:
                try:
                    body = await reader.readexactly(int(match.group(1)))
                except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                    break
            request = text + body.decode("latin-1", "replace")
            if "shadowscan-smug" in request or text.startswith("GPOST"):
                writer.write(_response("400 Bad Request", b"Bad request: GPOST not allowed"))
            else:
                writer.write(_response("200 OK", b"ok"))
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def strict_handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """سرور سخت‌گیرانه: درخواست با هر دو هدر CL و TE را رد می‌کند و اتصال را می‌بندد."""
    try:
        while True:
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except (asyncio.IncompleteReadError, ConnectionResetError):
                break
            text = head.decode("latin-1")
            if CL_RE.search(text) and re.search(r"(?im)^transfer-encoding:", text):
                writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                break
            match = CL_RE.search(text)
            if match:
                await reader.readexactly(int(match.group(1)))
            writer.write(_response("200 OK", b"ok"))
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


def start(port: int, strict: bool = False):
    """سرور را در یک thread جدا اجرا می‌کند؛ (thread, stop) برمی‌گرداند."""
    loop = asyncio.new_event_loop()
    stopped = threading.Event()

    def run():
        asyncio.set_event_loop(loop)
        server = loop.run_until_complete(asyncio.start_server(strict_handle if strict else handle, "127.0.0.1", port))
        try:
            while not stopped.is_set():
                loop.run_until_complete(asyncio.sleep(0.05))
        finally:
            server.close()
            loop.run_until_complete(server.wait_closed())
            loop.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    import time

    for _ in range(50):
        try:
            import socket

            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)
    return thread, stopped
