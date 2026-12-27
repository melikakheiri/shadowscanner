"""شبکه و اعتبارسنجی مقصد IP — سیاست دسترسی شبکه و محافظت DNS Rebinding/TOCTOU (v1.1.1).

یک بار DNS resolve می‌شود، تمام IPهای پاسخ بر اساس NetworkAccessPolicy سنجیده می‌شوند
و اتصال TCP به همان آدرس IP عددی اعتبارسنجی‌شده انجام می‌شود (بدون resolve مجدد دامنه).
SNI و هدر Host از نام دامنه اصلی Origin حفظ می‌شوند.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass

import httpcore
import httpx
from httpcore._backends.auto import AutoBackend
from httpx._config import create_ssl_context


class ScopeViolation(ValueError):
    """خطای خروج از Scope یا سیاست مقصد شبکه."""


Resolver = Callable[[str, int], Iterable[str]]


def default_dns_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    result: list[str] = []
    for info in infos:
        ip_text = str(info[4][0])
        if ip_text not in result:
            result.append(ip_text)
    return result


def canonicalize_ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """تبدیل رشته IP (حتی hex/octal/decimal IPv4 یا IPv4-mapped IPv6) به IP استاندارد بدون DNS."""
    text = (value or "").strip().strip("[]")
    if not text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}", text):
            return None
        try:
            ip = ipaddress.IPv4Address(socket.inet_aton(text))
        except OSError:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def normalize_url_host(host: str) -> str:
    text = (host or "").rstrip(".").lower()
    lit = canonicalize_ip_literal(text)
    if lit is not None:
        return str(lit)
    try:
        return text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation("Invalid hostname") from exc


def ip_category(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link_local"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_reserved or not ip.is_global:
        return "reserved"
    return None


@dataclass(frozen=True)
class NetworkAccessPolicy:
    """سیاست پیش‌فرض strict تمام مقصدهای loopback/private/link-local و غیرعمومی را ممنوع می‌کند."""

    allow_loopback: bool = False
    allow_private: bool = False
    allow_link_local: bool = False
    allow_unspecified: bool = False
    allow_multicast: bool = False
    allow_reserved: bool = False

    def _is_allowed(self, category: str | None) -> bool:
        if category is None:
            return True
        mapping = {
            "loopback": self.allow_loopback,
            "private": self.allow_private,
            "link_local": self.allow_link_local,
            "unspecified": self.allow_unspecified,
            "multicast": self.allow_multicast,
            "reserved": self.allow_reserved,
        }
        return bool(mapping.get(category, False))

    def validate_ip(self, ip_value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        if isinstance(ip_value, str):
            ip = canonicalize_ip_literal(ip_value)
            if ip is None:
                raise ScopeViolation(f"Invalid IP address destination: {ip_value!r}")
        else:
            ip = ip_value
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
        category = ip_category(ip)
        if not self._is_allowed(category):
            raise ScopeViolation(
                f"Destination IP {ip} is blocked by network policy (category: {category or 'restricted'})"
            )

    def validate_ips(
        self, ips: Iterable[str | ipaddress.IPv4Address | ipaddress.IPv6Address]
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        items = list(ips or [])
        if not items:
            raise ScopeViolation("DNS resolution returned no IP addresses")
        for item in items:
            self.validate_ip(item)
        canonical: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for item in items:
            parsed = ipaddress.ip_address(item) if isinstance(item, str) else item
            if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
                parsed = parsed.ipv4_mapped
            if parsed not in canonical:
                canonical.append(parsed)
        return canonical

    def resolve_validated_ips(
        self,
        host: str,
        port: int,
        *,
        dns_resolver: Resolver | None = None,
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        resolver = dns_resolver or default_dns_resolver
        try:
            resolved = list(resolver(host, port) or [])
        except ScopeViolation:
            raise
        except Exception as exc:
            raise ScopeViolation(f"DNS resolution failed for host {host!r}: {type(exc).__name__}") from exc
        return self.validate_ips(resolved)


def default_policy_for_host(host: str) -> NetworkAccessPolicy:
    """سیاست پیش‌فرض Scope: loopback فقط برای هدفی مجاز است که IP عددی loopback صریح باشد (لب محلی)."""
    text = (host or "").strip().strip("[]").rstrip(".")
    is_loopback_literal = False
    try:
        raw_ip = ipaddress.ip_address(text)
        is_loopback_literal = raw_ip.is_loopback
    except ValueError:
        is_loopback_literal = False
    return NetworkAccessPolicy(allow_loopback=is_loopback_literal)


def connect_validated_socket(
    host: str,
    port: int,
    policy: NetworkAccessPolicy,
    *,
    timeout: float = 6.0,
    dns_resolver: Resolver | None = None,
) -> socket.socket:
    """سوکت متصل به IP اعتبارسنجی‌شده برمی‌گرداند؛ خطای رد سیاست ScopeViolation و خطای اتصال OSError جداست."""
    validated = policy.resolve_validated_ips(host, port, dns_resolver=dns_resolver)
    last_error: OSError | None = None
    for ip_obj in validated:
        ip_text = str(ip_obj)
        family = socket.AF_INET if isinstance(ip_obj, ipaddress.IPv4Address) else socket.AF_INET6
        sock = socket.socket(family=family, type=socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect((ip_text, port))
            return sock
        except OSError as exc:
            sock.close()
            last_error = exc
    if last_error is not None:
        raise last_error
    raise ScopeViolation(f"No validated destination IP available for {host!r}")


class ScopedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Backend شبکه httpcore که اتصال TCP را به IP اعتبارسنجی‌شده محدود می‌کند."""

    def __init__(self, policy: NetworkAccessPolicy, *, dns_resolver: Resolver | None = None, inner_backend=None) -> None:
        self.policy = policy
        self.dns_resolver = dns_resolver
        self.inner_backend = inner_backend if inner_backend is not None else AutoBackend()
        self.connected_ips: list[str] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ) -> httpcore.AsyncNetworkStream:
        validated = self.policy.resolve_validated_ips(host, port, dns_resolver=self.dns_resolver)
        last_error: Exception | None = None
        for ip_obj in validated:
            ip_text = str(ip_obj)
            try:
                stream = await self.inner_backend.connect_tcp(
                    ip_text,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
                self.connected_ips.append(ip_text)
                return stream
            except Exception as exc:
                last_error = exc
        raise httpcore.ConnectError(f"All validated destination IPs unreachable: {type(last_error).__name__}")

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options=None):
        return await self.inner_backend.connect_unix_socket(path, timeout=timeout, socket_options=socket_options)

    async def sleep(self, seconds: float) -> None:
        await self.inner_backend.sleep(seconds)


class PinnedHTTPTransport(httpx.AsyncHTTPTransport):
    """ترنسپورت httpx که سوکت‌های TCP آن از ScopedNetworkBackend می‌گذرند."""

    def __init__(self, policy: NetworkAccessPolicy, *, dns_resolver: Resolver | None = None, verify: bool = False) -> None:
        self.network_backend = ScopedNetworkBackend(policy, dns_resolver=dns_resolver)
        ssl_context = create_ssl_context(verify=verify, cert=None, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context,
            max_connections=50,
            max_keepalive_connections=10,
            http1=True,
            http2=False,
            retries=0,
            network_backend=self.network_backend,
        )
