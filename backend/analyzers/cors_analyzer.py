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


CHECK_ORIGINS = (
    "https://shadowscan-check-a.invalid",
    "https://shadowscan-check-b.invalid",
)

CORS_RESPONSE_HEADERS = (
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
    "vary",
)


def credentials_enabled(value: str | None) -> bool:
    return bool(value and value.strip().lower() == "true")


def build_evidence(
    origin: str,
    response: httpx.Response,
) -> EvidenceResult:
    header_lines = []

    for header_name in CORS_RESPONSE_HEADERS:
        value = response.headers.get(header_name)
        if value:
            header_lines.append(f"{header_name}: {value}")

    if header_lines:
        response_body = "\n".join(header_lines)
    else:
        response_body = "No CORS response headers"

    return EvidenceResult(
        ev_type="response",
        title=f"CORS response for Origin: {origin}",
        request_data=(
            f"GET {response.request.url}\nOrigin: {origin}"
        ),
        response_data=(
            f"HTTP {response.status_code}\n{response_body}"
        ),
        extra_data={
            "origin": origin,
            "status_code": response.status_code,
            "allow_origin": response.headers.get(
                "access-control-allow-origin",
                "",
            ),
            "allow_credentials": response.headers.get(
                "access-control-allow-credentials",
                "",
            ),
        },
    )


class CorsAnalyzer(BaseAnalyzer):
    name = "cors_security"
    description = "بررسی سیاست‌های ناامن CORS"
    phase = ScanPhase.ANALYSIS
    category = "cors"

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session: httpx.AsyncClient,
    ) -> list[FindingResult]:
        observations: list[dict] = []
        evidences: list[EvidenceResult] = []

        for origin in CHECK_ORIGINS:
            response = await session.get(
                target_url,
                headers={"Origin": origin},
            )

            allow_origin = response.headers.get(
                "access-control-allow-origin",
                "",
            ).strip()

            allow_credentials = credentials_enabled(
                response.headers.get(
                    "access-control-allow-credentials"
                )
            )

            observations.append(
                {
                    "origin": origin,
                    "allow_origin": allow_origin,
                    "allow_credentials": allow_credentials,
                    "status_code": response.status_code,
                    "final_url": str(response.url),
                }
            )

            evidences.append(
                build_evidence(origin, response)
            )

        reflected_with_credentials = (
            len(observations) == len(CHECK_ORIGINS)
            and all(
                item["allow_origin"].lower()
                == item["origin"].lower()
                and item["allow_credentials"]
                for item in observations
            )
        )

        wildcard_observation = next(
            (
                item
                for item in observations
                if item["allow_origin"] == "*"
            ),
            None,
        )

        null_observation = next(
            (
                item
                for item in observations
                if item["allow_origin"].lower() == "null"
                and item["allow_credentials"]
            ),
            None,
        )

        context.cors_config = {
            "checked_origins": list(CHECK_ORIGINS),
            "observations": observations,
            "arbitrary_origin_reflection": (
                reflected_with_credentials
            ),
            "wildcard": wildcard_observation is not None,
            "null_origin_with_credentials": (
                null_observation is not None
            ),
        }

        findings: list[FindingResult] = []

        if reflected_with_credentials:
            findings.append(
                self._make_finding(
                    title=(
                        "بازتاب خودسرانه Origin همراه با "
                        "Allow-Credentials"
                    ),
                    description=(
                        "سرور برای دو Origin آزمایشی متفاوت، مقدار "
                        "Access-Control-Allow-Origin را دقیقاً برابر "
                        "همان Origin قرار داده و همچنین "
                        "Allow-Credentials: true برگردانده است. "
                        "این شواهد، بازتاب خودسرانه مبدا را نشان "
                        "می‌دهند؛ اثر واقعی آن به احراز هویت، سیاست "
                        "کوکی‌ها و حساسیت پاسخ بستگی دارد."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    cvss_score=7.0,
                    impact=(
                        "در صورت ارسال کوکی‌های احراز هویت، وجود داده "
                        "حساس و اجازه سیاست مرورگر، یک سایت مخرب "
                        "می‌تواند پاسخ‌های Cross-Origin را بخواند."
                    ),
                    remediation=(
                        "به‌جای بازتاب هر Origin، از یک Allowlist دقیق "
                        "برای مبدا‌های مجاز استفاده کن. در صورت متغیر "
                        "بودن پاسخ، هدر Vary: Origin را نیز تنظیم کن."
                    ),
                    location=target_url,
                    evidence=evidences,
                    evidence_summary=(
                        "هر دو Origin آزمایشی عیناً در "
                        "Access-Control-Allow-Origin بازتاب شدند و "
                        "Allow-Credentials برابر true بود."
                    ),
                )
            )

        if wildcard_observation is not None:
            if wildcard_observation["allow_credentials"]:
                findings.append(
                    self._make_finding(
                        title=(
                            "ترکیب Access-Control-Allow-Origin: * "
                            "با Allow-Credentials"
                        ),
                        description=(
                            "سرور wildcard را همراه با "
                            "Allow-Credentials: true برگردانده است. "
                            "مرورگرهای مدرن معمولاً درخواست‌های "
                            "Credentialed با این ترکیب را رد می‌کنند؛ "
                            "بنابراین این مورد به‌تنهایی بهره‌برداری "
                            "موفق را ثابت نمی‌کند، اما پیکربندی "
                            "نادرست است."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.CERTAIN,
                        cvss_score=0.0,
                        impact=(
                            "احتمال تفسیر متفاوت توسط کلاینت‌های "
                            "غیرمرورگری و ایجاد دسترسی ناخواسته در "
                            "تغییرات بعدی پیکربندی."
                        ),
                        remediation=(
                            "اگر Credentials لازم نیست، آن را غیرفعال "
                            "کن؛ در غیر این صورت به‌جای wildcard از "
                            "مبدا‌های مشخص و مجاز استفاده کن."
                        ),
                        location=target_url,
                        evidence=evidences,
                        evidence_summary=(
                            "Access-Control-Allow-Origin: * و "
                            "Access-Control-Allow-Credentials: true"
                        ),
                    )
                )
            else:
                findings.append(
                    self._make_finding(
                        title="سیاست CORS برای همه مبداها باز است",
                        description=(
                            "سرور Access-Control-Allow-Origin: * "
                            "برگردانده است. این مورد به‌خودی‌خود "
                            "آسیب‌پذیری اثبات‌شده نیست و برای منابع "
                            "کاملاً عمومی می‌تواند عمدی باشد."
                        ),
                        severity=Severity.INFO,
                        confidence=Confidence.TENTATIVE,
                        cvss_score=0.0,
                        impact=(
                            "در صورت وجود داده غیرعمومی در پاسخ، هر "
                            "سایتی می‌تواند آن را Cross-Origin بخواند."
                        ),
                        remediation=(
                            "اگر پاسخ حاوی داده غیرعمومی است، دسترسی "
                            "را به Allowlist مشخصی از مبداها محدود کن."
                        ),
                        location=target_url,
                        evidence=evidences,
                        evidence_summary=(
                            "Access-Control-Allow-Origin: * بدون "
                            "Allow-Credentials"
                        ),
                    )
                )

        if null_observation is not None:
            findings.append(
                self._make_finding(
                    title=(
                        "اجازه‌دادن به Origin با مقدار null همراه "
                        "با Credentials"
                    ),
                    description=(
                        "سرور برای Origin با مقدار null، دسترسی "
                        "Cross-Origin همراه با Credentials فعال کرده "
                        "است. مقدار null می‌تواند مربوط به اسناد "
                        "Sandbox شده یا برخی زمینه‌های خاص باشد."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.FIRM,
                    cvss_score=5.4,
                    impact=(
                        "در شرایط خاص و در صورت وجود Session معتبر، "
                        "امکان خواندن پاسخ از یک زمینه با مبدا null "
                        "ایجاد می‌شود."
                    ),
                    remediation=(
                        "مقدار null را از مبدا‌های مجاز حذف کن و "
                        "فقط دامنه‌های مشخص و موردنیاز را اجازه بده."
                    ),
                    location=target_url,
                    evidence=evidences,
                    evidence_summary=(
                        "Access-Control-Allow-Origin: null و "
                        "Access-Control-Allow-Credentials: true"
                    ),
                )
            )

        return findings

    def _make_finding(
        self,
        *,
        title: str,
        description: str,
        severity: Severity,
        confidence: Confidence,
        cvss_score: float,
        impact: str,
        remediation: str,
        location: str,
        evidence: list[EvidenceResult],
        evidence_summary: str,
    ) -> FindingResult:
        return FindingResult(
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            category="cors",
            cwe_id="CWE-942",
            cvss_score=cvss_score,
            impact=impact,
            remediation=remediation,
            location=location,
            http_method="GET",
            evidence_summary=evidence_summary,
            evidence=evidence,
            is_exploited=False,
        )