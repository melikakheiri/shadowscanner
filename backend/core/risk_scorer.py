from analyzers.base import Confidence, FindingResult, Severity

SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 1.0,
}

CONFIDENCE_MULTIPLIER: dict[Confidence, float] = {
    Confidence.CERTAIN: 1.0,
    Confidence.FIRM: 0.8,
    Confidence.TENTATIVE: 0.5,
}


def calculate_risk_score(finding: FindingResult) -> float:
    """
    محاسبه امتیاز ریسک هر یافته بر اساس:
    - شدت (Severity)
    - میزان اطمینان (Confidence)
    - امتیاز CVSS (در صورت وجود)

    خروجی: عدد بین ۰ تا ۱۰۰
    """
    base = SEVERITY_WEIGHTS.get(finding.severity, 5.0)
    multiplier = CONFIDENCE_MULTIPLIER.get(finding.confidence, 0.5)

    # اگر CVSS وجود داشته باشد، از آن هم استفاده کن
    cvss_bonus = 0.0
    if finding.cvss_score > 0:
        cvss_bonus = finding.cvss_score * 0.3

    raw = (base * multiplier * 8) + cvss_bonus

    return round(min(max(raw, 0.0), 100.0), 2)
