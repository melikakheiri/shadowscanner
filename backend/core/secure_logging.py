"""Centralized redaction of credentials in database logs and exception messages.

Only strings produced for logging / error reporting are sanitized. Connection URLs,
credentials and configuration values used internally by the application are never
modified. Reuses the project's existing core.crypto.mask() helper.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit

try:
    from core.crypto import mask as _crypto_mask
except Exception:  # pragma: no cover - optional in minimal environments
    _crypto_mask = None

REDACTED = "[REDACTED]"

_SENSITIVE_KEYS = (
    "access_token", "refresh_token", "authorization", "client_secret",
    "conn_str", "connection_string", "database_url", "db_password",
    "fernet_key", "password", "passwd", "private_key", "pwd",
    "api-key", "api_key", "apikey", "postgres_password", "secret_key",
    "secret", "session", "signature", "token", "x-api-key", "auth", "dsn",
)
_KEY_ALT = "|".join(re.escape(k) for k in sorted(_SENSITIVE_KEYS, key=len, reverse=True))
_KV_QUOTED_RE = re.compile(
    r"(?P<key>\b(?:" + _KEY_ALT + r")\b)\s*(?P<sep>[:=]|=>)\s*(?P<q>[\"'])(?P<val>.*?)(?P=q)",
    re.IGNORECASE,
)
_KV_BARE_RE = re.compile(
    r"(?P<key>\b(?:" + _KEY_ALT + r")\b)\s*(?P<sep>[:=]|=>)\s*(?P<val>[^\s,;)\]}\"']+)",
    re.IGNORECASE,
)
_DB_URL_WITH_AUTH_RE = re.compile(
    r"(?P<url>\b(?:postgresql|postgres|mysql|mariadb|mongodb|redis)(?:\+[A-Za-z0-9_.-]+)?://"
    r"[^\s'\"<>()]+@[A-Za-z0-9._%+\-\[\]:]+(?:/[^\s'\"<>()?#]*)?(?:\?[^\s'\"<>()#]*)?)",
    re.IGNORECASE,
)
_DB_URL_NO_AUTH_RE = re.compile(
    r"(?P<url>\b(?:postgresql|postgres|mysql|mariadb)(?:\+[A-Za-z0-9_.-]+)?://"
    r"[A-Za-z0-9._%+\-\[\]:]*(?:/[^\s'\"<>()?#]*)?(?:\?[^\s'\"<>()#]*)?)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "client_secret",
    "code", "key", "password", "passwd", "pwd", "refresh_token", "secret",
    "secret_key", "session", "sig", "signature", "token", "x-api-key",
}
_QUERY_RE = re.compile(
    r"(?P<prefix>[?&])(?P<key>[A-Za-z0-9_.-]+)(?P<eq>=)(?P<val>[^&#\s\"']*)"
)


def _mask_value(value: str) -> str:
    """Mask a detected secret via the project helper without leaking any character."""
    if not value or set(value) == {"*"} or REDACTED in value or value.lower() == "bearer":
        return value
    if _crypto_mask is not None:
        return _crypto_mask(value, keep=0)
    return "*" * len(value)


def _kv_repl(match) -> str:
    val = match.group("val")
    prefix = match.group(0)[:match.start("val") - match.start(0)]
    suffix = match.group(0)[match.end("val") - match.start(0):]
    return prefix + _mask_value(val) + suffix


def _query_repl(match) -> str:
    if match.group("key").lower() in _SENSITIVE_QUERY_KEYS:
        return match.group("prefix") + match.group("key") + match.group("eq") + REDACTED
    return match.group(0)


def safe_db_url_description(database_url: str | None) -> str:
    """Non-sensitive diagnostic summary: host, port and database name only."""
    try:
        parts = urlsplit(str(database_url or ""))
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        host = parts.hostname or query.get("host") or "?"
        port = parts.port
        if port is None and str(query.get("port", "")).isdigit():
            port = int(query["port"])
        db_name = (parts.path or "").lstrip("/") or "?"
        return (
            f"database (host={host}, port={port if port is not None else '?'}, "
            f"db={db_name}; credentials {REDACTED})"
        )
    except Exception:
        return f"database (credentials {REDACTED})"


def redact_secrets(text, extra_secrets=()) -> str:
    """Remove credentials from any log/exception string; idempotent by design."""
    if text is None:
        return ""
    out = str(text)
    # 1) Complete DB connection strings (raw or URL-encoded credentials, with or without userinfo)
    out = _DB_URL_WITH_AUTH_RE.sub(lambda m: safe_db_url_description(m.group("url")), out)
    out = _DB_URL_NO_AUTH_RE.sub(lambda m: safe_db_url_description(m.group("url")), out)
    # 2) Bearer / JWT tokens and Authorization headers
    out = _BEARER_RE.sub("Bearer " + REDACTED, out)
    # 3) Optional caller-supplied literal secrets (defense in depth)
    for secret in extra_secrets:
        value = str(secret or "")
        if len(value) >= 3:
            out = out.replace(value, _mask_value(value))
    # 4) Sensitive key=value / key: value assignments (quoted then bare)
    out = _KV_QUOTED_RE.sub(_kv_repl, out)
    out = _KV_BARE_RE.sub(_kv_repl, out)
    # 5) Sensitive URL query parameters
    out = _QUERY_RE.sub(_query_repl, out)
    return out


def safe_error_text(exc: BaseException) -> str:
    """Exception type plus sanitized message (preserves diagnostics, hides secrets)."""
    return f"{type(exc).__name__}: {redact_secrets(str(exc))}"


_EVIDENCE_HEADER = re.compile(
    r"(?im)^([ \t]*(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key)\s*:)\s*[^\r\n]*"
)


def redact_record(value):
    """Sanitize a copy of persisted/report data, never live configuration."""
    if isinstance(value, dict):
        return {
            k: REDACTED if str(k).lower() in (*_SENSITIVE_KEYS, "cookie", "set-cookie")
            else redact_record(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_record(v) for v in value]
    if isinstance(value, str):
        return redact_secrets(_EVIDENCE_HEADER.sub(r"\1 [REDACTED]", value))
    return value
