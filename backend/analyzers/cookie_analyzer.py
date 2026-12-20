import httpx

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)


SESSION_COOKIE_NAMES = {
    "session",
    "sessionid",
    "session_id",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "laravel_session",
}

SESSION_KEYWORDS = (
    "session",
    "token",
    "auth",
    "jwt",
    "remember",
)


def parse_set_cookie(
    raw_cookie: str,
) -> tuple[str, dict[str, str | None]]:
    """تجزیه یک هدر Set-Cookie بدون از دست دادن flagها."""
    parts = [part.strip() for part in raw_cookie.split(";")]

    if not parts or "=" not in parts[0]:
        return "", {}

    name = parts[0].split("=", 1)[0].strip()
    attributes: dict[str, str | None] = {}

    for part in parts[1:]:
        if not part:
            continue

        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            attributes[part.strip().lower()] = None

    return name, attributes


def is_session_cookie(name: str) -> bool:
    name_lower = name.lower()

    return (
        name_lower in SESSION_COOKIE_NAMES
        or any(
            keyword in name_lower
            for keyword in SESSION_KEYWORDS
        )
    )


def make_finding(
    cookie_name: str,
    raw_cookie: str,
    location: str,
    status_code: int,
    **kwargs,
) -> FindingResult:
    evidence = EvidenceResult(
        ev_type="response",
        title=f"Set-Cookie: {cookie_name}",
        response_data=(
            f"HTTP {status_code}\nSet-Cookie: {raw_cookie}"
        ),
        raw_data=raw_cookie,
        extra_data={"cookie_name": cookie_name},
    )

    return FindingResult(
        location=location,
        evidence_summary=f"Set-Cookie: {raw_cookie}",
        evidence=[evidence],
        **kwargs,
    )


class CookieAnalyzer(BaseAnalyzer):
    name = "cookie_security"
    description = "بررسی ویژگی‌های امنیتی کوکی‌ها"
    phase = ScanPhase.ANALYSIS
    category = "session_management"

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session: httpx.AsyncClient,
    ) -> list[FindingResult]:
        response = await session.get(target_url)

        # استفاده از headers.raw برای حفظ چند هدر Set-Cookie
        raw_cookies = [
            value.decode("latin-1")
            for key, value in response.headers.raw
            if key.lower() == b"set-cookie"
        ]

        if not raw_cookies:
            context.cookies = []
            return []

        parsed_cookies: list[
            tuple[str, dict[str, str | None], str]
        ] = []

        for raw_cookie in raw_cookies:
            name, attributes = parse_set_cookie(raw_cookie)

            if name:
                parsed_cookies.append(
                    (name, attributes, raw_cookie)
                )

        context.cookies = [
            {
                "name": name,
                "secure": "secure" in attributes,
                "httponly": "httponly" in attributes,
                "samesite": attributes.get("samesite") or "",
            }
            for name, attributes, _raw_cookie in parsed_cookies
        ]

        findings: list[FindingResult] = []
        location = str(response.url)

        for name, attributes, raw_cookie in parsed_cookies:
            session_cookie = is_session_cookie(name)
            secure = "secure" in attributes
            httponly = "httponly" in attributes
            samesite = attributes.get("samesite") or ""

            category = (
                "session_management"
                if session_cookie
                else "misconfiguration"
            )

            common = {
                "cookie_name": name,
                "raw_cookie": raw_cookie,
                "location": location,
                "status_code": response.status_code,
                "category": category,
            }

            if not httponly:
                findings.append(
                    make_finding(
                        title=f"کوکی '{name}' فاقد HttpOnly است",
                        description=(
                            "بدون HttpOnly، مقدار کوکی از طریق JavaScript "
                            "در مرورگر قابل‌دسترسی است."
                        ),
                        severity=(
                            Severity.HIGH
                            if session_cookie
                            else Severity.MEDIUM
                        ),
                        confidence=Confidence.CERTAIN,
                        cwe_id="CWE-1004",
                        cvss_score=(
                            7.5 if session_cookie else 5.0
                        ),
                        impact=(
                            "احتمال سرقت Session یا توکن در صورت وجود XSS."
                        ),
                        remediation=(
                            f"ویژگی HttpOnly را به کوکی '{name}' اضافه کن."
                        ),
                        **common,
                    )
                )

            if not secure:
                findings.append(
                    make_finding(
                        title=f"کوکی '{name}' فاقد Secure است",
                        description=(
                            "بدون ویژگی Secure، مرورگر ممکن است کوکی را "
                            "روی ارتباط HTTP نیز ارسال کند."
                        ),
                        severity=(
                            Severity.HIGH
                            if session_cookie
                            else Severity.MEDIUM
                        ),
                        confidence=Confidence.CERTAIN,
                        cwe_id="CWE-614",
                        cvss_score=(
                            7.5 if session_cookie else 5.0
                        ),
                        impact=(
                            "احتمال افشای Session یا توکن در ارتباط ناامن."
                        ),
                        remediation=(
                            f"ویژگی Secure را برای کوکی '{name}' فعال کن "
                            "و سایت را روی HTTPS ارائه بده."
                        ),
                        **common,
                    )
                )

            if not samesite:
                findings.append(
                    make_finding(
                        title=f"کوکی '{name}' فاقد SameSite است",
                        description=(
                            "نبود SameSite می‌تواند کنترل ارسال کوکی در "
                            "درخواست‌های Cross-Site را دشوار کند."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.FIRM,
                        cwe_id="CWE-1275",
                        cvss_score=3.0,
                        impact=(
                            "افزایش احتمالی خطر CSRF و ارسال ناخواسته کوکی."
                        ),
                        remediation=(
                            f"برای کوکی '{name}' مقدار SameSite=Lax یا "
                            "SameSite=Strict تنظیم کن."
                        ),
                        **common,
                    )
                )

            elif samesite.lower() not in {
                "strict",
                "lax",
                "none",
            }:
                findings.append(
                    make_finding(
                        title=(
                            f"مقدار SameSite در کوکی '{name}' نامعتبر است"
                        ),
                        description=(
                            f"مقدار '{samesite}' معتبر نیست. مقادیر مجاز: "
                            "Strict، Lax و None."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CERTAIN,
                        cwe_id="CWE-1275",
                        cvss_score=4.0,
                        impact=(
                            "مرورگر ممکن است سیاست موردانتظار را اعمال نکند."
                        ),
                        remediation=(
                            "از یکی از مقادیر Strict، Lax یا None استفاده کن."
                        ),
                        **common,
                    )
                )

            elif samesite.lower() == "none" and not secure:
                findings.append(
                    make_finding(
                        title=(
                            f"کوکی '{name}' دارای SameSite=None "
                            "بدون Secure است"
                        ),
                        description=(
                            "مرورگرهای مدرن معمولاً SameSite=None را فقط "
                            "همراه Secure می‌پذیرند."
                        ),
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CERTAIN,
                        cwe_id="CWE-614",
                        cvss_score=5.0,
                        impact=(
                            "کوکی ممکن است توسط مرورگر رد شود."
                        ),
                        remediation=(
                            "همراه SameSite=None ویژگی Secure را نیز فعال کن."
                        ),
                        **common,
                    )
                )

        return findings