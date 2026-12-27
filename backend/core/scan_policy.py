import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

from core.local_fallback_db import add_scheme_if_missing


class ScopeViolation(ValueError):
    """زمانی ایجاد می‌شود که URL خارج از محدوده مجاز هدف باشد."""


@dataclass(frozen=True)
class ScanProfile:
    name: str
    follow_redirects: bool
    max_redirects: int
    allow_active_checks: bool
    allow_external_engines: bool


SCAN_PROFILES = {
    "safe": ScanProfile(
        name="safe",
        follow_redirects=True,
        max_redirects=3,
        allow_active_checks=False,
        allow_external_engines=False,
    ),
    "assessment": ScanProfile(
        name="assessment",
        follow_redirects=True,
        max_redirects=5,
        allow_active_checks=False,
        allow_external_engines=False,
    ),
    "lab-active": ScanProfile(
        name="lab-active",
        follow_redirects=True,
        max_redirects=5,
        allow_active_checks=True,
        allow_external_engines=False,
    ),
}


def get_scan_profile(config: dict | None = None) -> ScanProfile:
    profile_name = (config or {}).get("profile", "safe")

    if (
        not isinstance(profile_name, str)
        or profile_name not in SCAN_PROFILES
    ):
        raise ValueError(f"Unknown scan profile: {profile_name}")

    return SCAN_PROFILES[profile_name]


def _normalize_host(host: str) -> str:
    host = host.rstrip(".").lower()

    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeViolation("Invalid hostname") from exc


def _get_port(parsed, scheme: str) -> int:
    try:
        return parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ScopeViolation("Invalid port") from exc


def _normalize_path_prefix(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or value.startswith("//")
        or "?" in value
        or "#" in value
    ):
        raise ValueError(f"Invalid allowed path prefix: {value}")

    prefix = value.rstrip("/")
    return prefix or "/"


def _get_safe_path(raw_path: str) -> str:
    """
    مسیر را برای بررسی Scope آماده می‌کند و تلاش برای عبور
    با Dot Segment یا Backslash را رد می‌کند.
    """
    path = unquote(raw_path or "/")

    if "\x00" in path or "\\" in path:
        raise ScopeViolation("Unsafe characters in URL path")

    segments = path.split("/")

    if any(segment in {".", ".."} for segment in segments):
        raise ScopeViolation("Dot segments are not allowed")

    return path


def parse_ip_literal(host: str):
    """نمایش‌های مختلف IP (از جمله فرم‌های جایگزین IPv4 و IPv4-mapped IPv6) را به IP تبدیل می‌کند.
    برای نام‌های دامنه‌ای None برمی‌گرداند."""
    text = (host or "").strip().strip("[]").rstrip(".").lower()
    if not text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    # فرم‌های عددی جایگزین IPv4 که getaddrinfo/inet_aton به‌صورت IP تفسیر می‌کنند:
    # عدد صحیح دهدهی (2130706433)، هگز (0x7f000001) و بخش‌های هشت‌مبنا (0177.0.0.1)
    if re.fullmatch(r"[0-9a-fx.]+", text) and any(ch.isdigit() for ch in text):
        try:
            return ipaddress.IPv4Address(socket.inet_aton(text))
        except OSError:
            return None
    return None


def _ip_violation(ip) -> str | None:
    if ip.is_loopback:
        return "loopback address"
    if ip.is_private:
        return "private address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_reserved:
        return "reserved address"
    return None


def _resolve_name(host: str) -> str:
    name = (host or "").strip().rstrip(".")
    if name and not name.isascii():
        try:
            return name.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return name
    return name


def _ips_from_getaddrinfo(infos) -> list:
    ips = []
    for info in infos:
        ip = parse_ip_literal(str(info[4][0]))
        if ip is not None and ip not in ips:
            ips.append(ip)
    return ips


async def resolve_host_ips(host: str, port: int) -> list:
    """DNS را حل می‌کند و همهٔ IPهای یکتا را برمی‌گرداند (بدون کش؛ هر اتصال حل تازه)."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(_resolve_name(host), port, type=socket.SOCK_STREAM)
    return _ips_from_getaddrinfo(infos)


def resolve_host_ips_sync(host: str, port: int) -> list:
    """نسخهٔ همگام resolve_host_ips برای کلاینت‌های سوکت خام."""
    infos = socket.getaddrinfo(_resolve_name(host), port, type=socket.SOCK_STREAM)
    return _ips_from_getaddrinfo(infos)


@dataclass(frozen=True)
class ScopeGuard:
    scheme: str
    host: str
    port: int
    allowed_path_prefixes: tuple[str, ...]
    allow_subdomains: bool = False

    @classmethod
    def from_target(
        cls,
        target_url: str,
        scope_config: dict | None = None,
    ) -> "ScopeGuard":
        config = scope_config or {}
        normalized_target = add_scheme_if_missing(target_url)
        parsed = urlsplit(normalized_target)
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Target must be a valid HTTP/HTTPS URL")

        host = _normalize_host(parsed.hostname)
        port = _get_port(parsed, scheme)

        raw_prefixes = config.get("allowed_path_prefixes")

        if raw_prefixes is None:
            raw_prefixes = [parsed.path or "/"]

        if (
            not isinstance(raw_prefixes, (list, tuple))
            or not raw_prefixes
        ):
            raise ValueError(
                "allowed_path_prefixes must be a non-empty list"
            )

        prefixes = tuple(
            _normalize_path_prefix(item)
            for item in raw_prefixes
        )

        allow_subdomains = config.get("allow_subdomains", False)

        if not isinstance(allow_subdomains, bool):
            raise ValueError("allow_subdomains must be boolean")

        return cls(
            scheme=scheme,
            host=host,
            port=port,
            allowed_path_prefixes=prefixes,
            allow_subdomains=allow_subdomains,
        )

    def _host_matches(self, host: str) -> bool:
        if host == self.host:
            return True

        return (
            self.allow_subdomains
            and host.endswith("." + self.host)
        )

    def validate_resolved_ip(self, ip):
        """
        IP مقصدِ حل‌شده از DNS را در برابر سیاست اسکوپ اعتبارسنجی می‌کند و IP نرمال‌شده را برمی‌گرداند.
        IPهای خصوصی/لوپ‌بک/لینک‌لایک فقط وقتی مجازند که خودشان صریحاً در اسکوپ باشند
        (مثل تارگت لب با IP تحت‌اللفظی 127.0.0.1 یا localhost).
        """
        parsed = (
            ip
            if isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address))
            else parse_ip_literal(str(ip))
        )
        if parsed is None:
            raise ScopeViolation(f"Unparseable resolved address: {ip!r}")
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped

        scope_ip = parse_ip_literal(self.host)
        if scope_ip is not None and parsed == scope_ip:
            return parsed
        if self.host == "localhost" and parsed.is_loopback:
            return parsed

        reason = _ip_violation(parsed)
        if reason:
            raise ScopeViolation(
                f"Resolved address {parsed} is a {reason} and is not explicitly in scope"
            )
        return parsed

    def _path_matches(self, path: str) -> bool:
        for prefix in self.allowed_path_prefixes:
            if prefix == "/":
                return True

            if path == prefix or path.startswith(prefix + "/"):
                return True

        return False

    def validate_url(self, url: str) -> str:
        """
        URL را اعتبارسنجی می‌کند و نسخه بدون Fragment را برمی‌گرداند.
        در صورت خروج از Scope، ScopeViolation ایجاد می‌کند.
        """
        if not isinstance(url, str) or not url:
            raise ScopeViolation("URL is empty")

        try:
            parsed = urlsplit(url)
        except ValueError as exc:
            raise ScopeViolation("Invalid URL") from exc

        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"}:
            raise ScopeViolation("Only HTTP/HTTPS URLs are allowed")

        if parsed.username is not None or parsed.password is not None:
            raise ScopeViolation("Userinfo in URLs is not allowed")

        if not parsed.hostname:
            raise ScopeViolation("URL has no hostname")

        host = _normalize_host(parsed.hostname)
        port = _get_port(parsed, scheme)

        if scheme != self.scheme:
            raise ScopeViolation(
                f"Scheme out of scope: {scheme}"
            )

        if port != self.port:
            raise ScopeViolation(
                f"Port out of scope: {port}"
            )

        if not self._host_matches(host):
            raise ScopeViolation(
                f"Host out of scope: {host}"
            )

        path = _get_safe_path(parsed.path or "/")

        if not self._path_matches(path):
            raise ScopeViolation(
                f"Path out of scope: {path}"
            )

        return urlunsplit(
            (
                scheme,
                parsed.netloc,
                parsed.path or "/",
                parsed.query,
                "",
            )
        )
