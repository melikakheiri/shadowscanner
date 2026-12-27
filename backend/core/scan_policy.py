from dataclasses import dataclass
from urllib.parse import unquote, urlsplit, urlunsplit

from core.local_fallback_db import add_scheme_if_missing
from core.network_policy import NetworkAccessPolicy, ScopeViolation, normalize_url_host

__all__ = [
    "ScopeViolation",
    "ScanProfile",
    "SCAN_PROFILES",
    "get_scan_profile",
    "ScopeGuard",
]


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
    return normalize_url_host(host)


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


@dataclass(frozen=True)
class ScopeGuard:
    scheme: str
    host: str
    port: int
    allowed_path_prefixes: tuple[str, ...]
    allow_subdomains: bool = False
    network_policy: NetworkAccessPolicy | None = None

    @classmethod
    def from_target(
        cls,
        target_url: str,
        scope_config: dict | None = None,
        *,
        network_policy: NetworkAccessPolicy | None = None,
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
            network_policy=network_policy,
        )

    def effective_network_policy(self) -> NetworkAccessPolicy:
        if self.network_policy is not None:
            return self.network_policy
        from core.network_policy import default_policy_for_host

        return default_policy_for_host(self.host)

    def validate_raw_destination(self, host: str, port: int, tls: bool | None = None) -> None:
        normalized = normalize_url_host(host)
        if tls is True and self.scheme != "https":
            raise ScopeViolation(f"TLS not allowed for non-HTTPS scope ({self.scheme})")
        if port != self.port:
            raise ScopeViolation(f"Port out of scope for raw socket: {port} (expected {self.port})")
        if not self._host_matches(normalized):
            raise ScopeViolation(f"Host out of scope for raw socket: {normalized}")

    def _host_matches(self, host: str) -> bool:
        if host == self.host:
            return True

        return (
            self.allow_subdomains
            and host.endswith("." + self.host)
        )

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
