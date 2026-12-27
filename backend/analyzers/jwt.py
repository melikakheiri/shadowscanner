"""
آنالایزر JWT (فاز analysis + تست فعال اختیاری) — CWE-347.

سه بررسی:
  ۱) پسیو: توکن‌های JWT را در Set-Cookie و بدنه‌ی صفحات پیدا می‌کند و هدر/پیلود را
     بدون تأیید امضا دیکد می‌کند. alg=none یا امضای خالی → یافته‌ی بحرانی.
  ۲) پسیو (آفلاین): امضای HMAC توکن با یک واژه‌نامه‌ی کوچک از رمزهای رایج مقایسه می‌شود
     (بدون ارسال هیچ درخواستی) → «رمز امضای ضعیف».
  ۳) فعال (فقط پروفایل lab-active): نسخه‌ی alg=none و نسخه‌ی پیلود دستکاری‌شده را
     به همان URLهایی می‌فرستد که توکن برایشان استفاده می‌شود؛ اگر پاسخ مثل حالت
     احراز هویت‌شده بود → «امضا بررسی نمی‌شود».

هیچ مقدار توکن یا رمز در شواهد ذخیره نمی‌شود (فقط طول، الگوریتم و نام claimها).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import time

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)
from core.finding_factory import make_finding
from core.probe_utils import MAX_BODY, active_allowed, body_of, profile_name, status_of

logger = logging.getLogger("shadowscan.analyzers.jwt")

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")

# رمزهای رایج؛ فقط برای تشخیص ضعیف بودن، هرگز در شواهد ذخیره نمی‌شود
WEAK_SECRETS: tuple[str, ...] = (
    "secret", "password", "123456", "12345678", "key", "jwt_secret", "changeme",
    "your-256-bit-secret", "supersecret", "test", "admin", "letmein", "qwerty",
    "abc123", "iloveyou", "default", "token", "secretkey", "mysecret", "s3cr3t",
)
HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
MAX_TOKENS = 3
MAX_URLS = 5
AUTH_PATH_RE = re.compile(r"(me|profile|account|dashboard|admin|user|settings|private|protected|session|whoami|info)", re.I)
MAX_BODY_DIFF = 0.05


def b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_token(token: str) -> tuple[dict, dict]:
    """هدر و پیلود را بدون تأیید امزا برمی‌گرداند؛ در خطا دیکشنری خالی."""
    parts = token.split(".")
    if len(parts) < 2:
        return {}, {}
    try:
        header = json.loads(b64url_decode(parts[0]) or b"{}")
        payload = json.loads(b64url_decode(parts[1]) or b"{}")
    except (ValueError, TypeError):
        return {}, {}
    return (header if isinstance(header, dict) else {}), (payload if isinstance(payload, dict) else {})


def sign_hs(payload_b64: str, header_b64: str, secret: str, alg: str) -> str:
    digest = HMAC_ALGS.get(alg, hashlib.sha256)
    signature = hmac.new(secret.encode("utf-8"), f"{header_b64}.{payload_b64}".encode("ascii"), digest).digest()
    return b64url_encode(signature)


def guess_secret(token: str) -> str | None:
    """اگر امضای HMAC با یک رمز رایج ساخته شده باشد، همان رمز را برمی‌گرداند."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[2]:
        return None
    header, _ = decode_token(token)
    alg = str(header.get("alg", "HS256"))
    if alg not in HMAC_ALGS:
        return None
    for secret in WEAK_SECRETS:
        try:
            candidate = sign_hs(parts[1], parts[0], secret, alg)
        except Exception:
            continue
        if hmac.compare_digest(candidate, parts[2]):
            return secret
    return None


def unsigned_variant(token: str) -> str:
    """نسخه‌ی alg=none با امضای خالی."""
    header, _ = decode_token(token)
    parts = token.split(".")
    header["alg"] = "none"
    header.pop("kid", None)
    return f"{b64url_encode(json.dumps(header, separators=(',', ':')).encode())}.{parts[1]}."


def tampered_variant(token: str) -> str:
    """پیلود با نقش admin ولی امضای اصلی (برای بررسی مقید بودن پیلود به امضا)."""
    header, payload = decode_token(token)
    parts = token.split(".")
    if len(parts) != 3:
        return token
    payload["role"] = "admin"
    payload["iss"] = "shadowscan"
    return f"{parts[0]}.{b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}.{parts[2]}"


def extract_tokens(*texts: str) -> list[str]:
    found: list[str] = []
    for text in texts:
        for match in JWT_RE.findall(text or ""):
            if match not in found and len(found) < MAX_TOKENS:
                found.append(match)
    return found


def set_cookie_headers(response) -> list[str]:
    get_list = getattr(getattr(response, "headers", None), "get_list", None)
    if callable(get_list):
        try:
            return list(get_list("set-cookie"))
        except Exception:
            pass
    headers = getattr(response, "headers", None) or {}
    items = headers.items() if hasattr(headers, "items") else headers
    return [str(value) for key, value in items if str(key).lower() == "set-cookie"]


def _cookie_name(raw: str) -> str:
    return raw.split(";", 1)[0].split("=", 1)[0].strip()


def _looks_same(a_status: int, a_body: str, b_status: int, b_body: str) -> bool:
    if a_status != b_status:
        return False
    longest = max(len(a_body), len(b_body)) or 1
    return abs(len(a_body) - len(b_body)) / longest <= MAX_BODY_DIFF


class JwtAnalyzer(BaseAnalyzer):
    name = "jwt"
    description = "بررسی توکن‌های JWT: alg=none، رمز امضای ضعیف و بررسی‌نشدن امضا (تست فعال اختیاری)"
    phase = ScanPhase.ANALYSIS
    category = "jwt"

    async def should_run(self, context: ScanContext) -> bool:
        return bool(self.enabled)

    async def _fetch(self, session, url: str, headers: dict | None = None):
        try:
            return await session.get(url, headers=headers or {})
        except Exception as exc:
            logger.debug("jwt: دریافت %s ناموفق: %s", url, exc)
            return None

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session,
    ) -> list[FindingResult]:
        findings: list[FindingResult] = []

        response = await self._fetch(session, target_url)
        if response is None:
            return findings

        cookies = set_cookie_headers(response)
        body = body_of(response)[:MAX_BODY]

        # (توکن، محل مشاهده، نام کوکی یا None)
        seen: list[tuple[str, str, str | None]] = []
        cookie_values: list[tuple[str, str]] = []
        for raw in cookies:
            head = raw.split(";", 1)[0]
            if "=" in head:
                name, value = head.split("=", 1)
                cookie_values.append((name.strip(), value.strip()))
        # کوکی‌های نشست کلاینت (مثلاً توکنی که در پاسخ لاگین ست شده)
        get_cookies = getattr(session, "get_cookies", None)
        if callable(get_cookies):
            for name, value in (get_cookies() or {}).items():
                if not any(n == name for n, _ in cookie_values):
                    cookie_values.append((str(name), str(value)))
        for name, value in cookie_values:
            for token in extract_tokens(value):
                seen.append((token, f"Cookie: {name}", name))
        for token in extract_tokens(body):
            seen.append((token, "بدنه‌ی صفحه", None))

        if not seen:
            return findings

        _auth_baseline = (status_of(response), body_of(response))
        can_test = active_allowed(session)
        if not can_test:
            logger.info("jwt: پروفایل «%s» اجازه تست فعال ندارد؛ فقط بررسی پسیو انجام شد.", profile_name(session))

        discovered = [u for u in context.discovered_urls if u != target_url]
        # صفحاتی که به احراز هویت وابسته‌اند اول تست می‌شوند
        prioritized = [u for u in discovered if AUTH_PATH_RE.search(u.split("://", 1)[-1])] + [u for u in discovered if not AUTH_PATH_RE.search(u.split("://", 1)[-1])]
        tested_urls = ([target_url] + prioritized)[:MAX_URLS]

        for token, where, cookie_name in seen:
            header, payload = decode_token(token)
            alg = str(header.get("alg", ""))
            parts = token.split(".")
            has_signature = len(parts) == 3 and bool(parts[2])
            claims = sorted(str(k) for k in payload.keys())
            summary = f"alg={alg or '?'} claims={','.join(claims)[:80]} محل={where}"

            if alg.lower() == "none" or not has_signature:
                findings.append(self._finding(
                    target_url, "JWT بدون امضا (alg=none)", Severity.CRITICAL, Confidence.CERTAIN,
                    "توکن با الگوریتم none یا امضای خالی صادر شده است؛ هر کسی می‌تواند توکن جعلی با پیلود دلخواه بسازد.",
                    summary, where, alg, claims, poc_note="curl -s -H 'Cookie: jwt_tok=<header>.<payload>.' {target}/me",
                ))
                continue

            secret = guess_secret(token)
            if secret:
                findings.append(self._finding(
                    target_url, "JWT با رمز امضای ضعیف", Severity.HIGH, Confidence.CERTAIN,
                    "امضای HMAC توکن با یکی از رمزهای رایج ساخته شده است. مهاجم می‌تواند توکن معتبر با پیلود دلخواه بسازد.",
                    summary + " (رمز رایج از واژه‌نامه)", where, alg, claims,
                    poc_note="# رمز ضعیف با واژه‌نامه‌ی رایج حدس زده شد — توکن جعلی بسازید:\npython -c \"import jwt; print(jwt.encode({'role':'admin'}, '<weak-secret>', algorithm='HS256'))\"",
                    extra={"weak_secret_rank": WEAK_SECRETS.index(secret) + 1},
                ))

            if not can_test:
                continue

            # ── تست فعال: مقایسه‌ی احراز‌شده / بدون توکن / alg=none / پیلود دستکاری‌شده ──
            for url in tested_urls:
                if cookie_name is None:
                    break  # توکن در بدنه بوده؛ محل استفاده مشخص نیست
                def cookie_header(value: str, c_name: str = cookie_name) -> dict[str, str]:
                    return {"Cookie": f"{c_name}={value}"}
                auth = await self._fetch(session, url, cookie_header(token))
                none_resp = await self._fetch(session, url, cookie_header(unsigned_variant(token)))
                tampered = await self._fetch(session, url, cookie_header(tampered_variant(token)))
                unauth = await self._fetch(session, url, cookie_header(""))
                if None in (auth, none_resp, tampered, unauth):
                    continue

                auth_s, auth_b = status_of(auth), body_of(auth)
                unauth_s, unauth_b = status_of(unauth), body_of(unauth)

                if _looks_same(auth_s, auth_b, unauth_s, unauth_b):
                    continue  # این URL به توکن وابسته نیست

                if _looks_same(auth_s, auth_b, status_of(none_resp), body_of(none_resp)):
                    findings.append(self._finding(
                        url, "JWT با alg=none پذیرفته می‌شود (امضا بررسی نمی‌شود)", Severity.CRITICAL, Confidence.CERTAIN,
                        "سرور توکنی را که alg=none و بدون امضا دارد مثل توکن معتبر قبول می‌کند.",
                        summary, where, alg, claims, url,
                        evidence_pairs=[("با توکن اصلی", auth_s, len(auth_b)), ("alg=none بدون امضا", status_of(none_resp), len(body_of(none_resp))), ("بدون توکن", unauth_s, len(unauth_b))],
                        poc_note=f"curl -s -H 'Cookie: {cookie_name}=<header>.<payload>.' {url}",
                    ))
                    break

                if _looks_same(auth_s, auth_b, status_of(tampered), body_of(tampered)):
                    findings.append(self._finding(
                        url, "JWT با پیلود دستکاری‌شده پذیرفته می‌شود", Severity.CRITICAL, Confidence.CERTAIN,
                        "پیلود توکن تغییر کرد (role=admin) ولی امضای اصلی باقی ماند و سرور آن را قبول کرد؛ یعنی امضا بررسی نمی‌شود.",
                        summary, where, alg, claims, url,
                        evidence_pairs=[("با توکن اصلی", auth_s, len(auth_b)), ("پیلود دستکاری‌شده", status_of(tampered), len(body_of(tampered))), ("بدون توکن", unauth_s, len(unauth_b))],
                        poc_note=f"python -c \"import jwt; print(jwt.encode({{'role':'admin'}}, '<secret>', algorithm='HS256'))\"  # سپس با Cookie: {cookie_name}=… به {url}",
                    ))
                    break

        return findings

    def _finding(
        self,
        location: str,
        title: str,
        severity: Severity,
        confidence: Confidence,
        description: str,
        summary: str,
        where: str,
        alg: str,
        claims: list[str],
        tested_url: str | None = None,
        evidence_pairs: list[tuple[str, int, int]] | None = None,
        poc_note: str = "",
        extra: dict | None = None,
    ) -> FindingResult:
        evidence = [
            EvidenceResult(
                ev_type="raw",
                title="خلاصه‌ی توکن (بدون مقدار)",
                raw_data=f"{summary}\nالگوریتم: {alg or '?'}\nclaimها: {', '.join(claims)}\nمحل مشاهده: {where}",
                extra_data={"alg": alg, "claims": claims, "where": where, "token_length": None, **(extra or {})},
            )
        ]
        for label, status, length in evidence_pairs or []:
            evidence.append(
                EvidenceResult(
                    ev_type="diff",
                    title="مقایسه‌ی پاسخ‌ها",
                    response_data=f"{label}: HTTP {status} / {length} بایت",
                    extra_data={"label": label, "status": status, "length": length},
                )
            )
        if poc_note:
            evidence.append(EvidenceResult(ev_type="poc", title="PoC — بازتولید دستی (اجرا نشده)", payload=poc_note, extra_data={"executed": False}))

        return make_finding(
            title=title,
            category="jwt",
            location=location,
            target=location,
            description=description,
            cwe_id="CWE-347",
            severity=severity,
            confidence=confidence,
            evidence_summary=summary,
            include_poc=False,
            evidence=evidence,
        )


def _unused(*_args):  # pragma: no cover
    return time.time()
