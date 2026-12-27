import ipaddress
import json
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from analyzers.base import (
    BaseAnalyzer,
    Confidence,
    EvidenceResult,
    FindingResult,
    ScanContext,
    ScanPhase,
    Severity,
)
from core.scan_policy import resolve_host_ips_sync

OLD_TLS_VERSIONS = {
    "SSLv2",
    "SSLv3",
    "TLSv1",
    "TLSv1.1",
}


def tls_handshake(
    host: str,
    port: int,
    timeout: float,
    verify: bool,
    validated_ip: str | None = None,
) -> dict:
    """انجام handshake و دریافت اطلاعات پروتکل و گواهی."""
    if verify:
        context = ssl.create_default_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (validated_ip or host, port),
        timeout=timeout,
    ) as raw_socket:
        raw_socket.settimeout(timeout)

        with context.wrap_socket(
            raw_socket,
            server_hostname=host,
        ) as tls_socket:
            cert_der = tls_socket.getpeercert(binary_form=True)

            if not cert_der:
                raise ValueError(
                    "Server did not provide a TLS certificate"
                )

            cipher = tls_socket.cipher()

            return {
                "version": tls_socket.version() or "",
                "cipher": cipher[0] if cipher else "",
                "cert_der": cert_der,
            }


def get_san_names(
    cert: x509.Certificate,
) -> tuple[list[str], list[str]]:
    """دریافت DNS SAN و IP SAN از گواهی."""
    try:
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        return [], []

    dns_names = list(
        san.get_values_for_type(x509.DNSName)
    )
    ip_names = [
        str(item)
        for item in san.get_values_for_type(x509.IPAddress)
    ]

    return dns_names, ip_names


def dns_pattern_matches(pattern: str, hostname: str) -> bool:
    """
    تطابق DNS SAN.
    wildcard فقط به شکل *.example.com و برای یک label پشتیبانی می‌شود.
    """
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()

    if "*" not in pattern:
        return pattern == hostname

    if (
        not pattern.startswith("*.")
        or pattern.count("*") != 1
    ):
        return False

    first_label, separator, remainder = hostname.partition(".")

    return (
        bool(first_label and separator)
        and remainder == pattern[2:]
    )


def check_hostname(
    hostname: str,
    dns_names: list[str],
    ip_names: list[str],
) -> tuple[bool, str]:
    """بررسی مستقل تطابق نام هدف با SAN گواهی."""
    host = hostname.rstrip(".")

    try:
        ip_address = ipaddress.ip_address(host)
    except ValueError:
        ip_address = None

    if ip_address is not None:
        for item in ip_names:
            try:
                if ipaddress.ip_address(item) == ip_address:
                    return True, ""
            except ValueError:
                continue

        return (
            False,
            "Target IP address is not present in certificate SAN.",
        )

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        host = host.lower()

    if not dns_names:
        return (
            False,
            "Certificate has no DNS Subject Alternative Name.",
        )

    if any(
        dns_pattern_matches(pattern, host)
        for pattern in dns_names
    ):
        return True, ""

    return (
        False,
        (
            f"{hostname} does not match any DNS SAN "
            "in the certificate."
        ),
    )


class TlsAnalyzer(BaseAnalyzer):
    name = "tls_ssl_security"
    description = "بررسی پروتکل TLS و گواهی SSL/TLS"
    phase = ScanPhase.ANALYSIS
    category = "tls"
    timeout = 10.0

    async def analyze(
        self,
        target_url: str,
        context: ScanContext,
        session: httpx.AsyncClient,
    ) -> list[FindingResult]:
        parsed = urlparse(target_url)

        # برای اهداف HTTP یافته TLS تولید نمی‌کنیم.
        if parsed.scheme.lower() != "https":
            context.ssl_info = {
                "skipped": True,
                "reason": "Target is not HTTPS",
            }
            return []

        host = parsed.hostname

        if not host:
            raise ValueError("HTTPS target has no hostname")

        port = parsed.port or 443

        # DNS در برابر ScopeGuard اعتبارسنجی می‌شود و اتصال به IP پین‌شده می‌رود؛
        # SNI و بررسی گواهی همچنان روی نام اصلی می‌مانند.
        scope = getattr(session, "scope", None)
        validated_ip = None
        if scope is not None:
            resolved_ips = resolve_host_ips_sync(host, port)
            if not resolved_ips:
                raise ValueError(f"DNS resolution returned no addresses for {host}")
            validated = [scope.validate_resolved_ip(ip) for ip in resolved_ips]
            validated_ip = str(validated[0])

        # ابتدا بدون اعتبارسنجی متصل می‌شویم تا بتوانیم
        # گواهی نامعتبر را نیز برای تحلیل دریافت کنیم.
        observed = tls_handshake(
            host=host,
            port=port,
            timeout=self.timeout,
            verify=False,
            validated_ip=validated_ip,
        )

        cert = x509.load_der_x509_certificate(
            observed["cert_der"]
        )

        dns_names, ip_names = get_san_names(cert)
        hostname_ok, hostname_detail = check_hostname(
            host,
            dns_names,
            ip_names,
        )

        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        now = datetime.now(UTC)

        # اعتبارسنجی مستقل با Trust Store پیش‌فرض سیستم.
        try:
            tls_handshake(
                host=host,
                port=port,
                timeout=self.timeout,
                verify=True,
                validated_ip=validated_ip,
            )
            verification_status = "verified"
            verification_error = ""

        except ssl.SSLCertVerificationError as exc:
            verification_status = "failed"
            verification_error = str(exc)

        except (ssl.SSLError, OSError) as exc:
            verification_status = "unknown"
            verification_error = (
                f"{type(exc).__name__}: {exc}"
            )

        metadata = {
            "host": host,
            "port": port,
            "protocol": observed["version"],
            "cipher": observed["cipher"],
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "serial_number": str(cert.serial_number),
            "sha256_fingerprint": cert.fingerprint(
                hashes.SHA256()
            ).hex(),
            "not_valid_before": not_before.isoformat(),
            "not_valid_after": not_after.isoformat(),
            "dns_san": dns_names,
            "ip_san": ip_names,
            "hostname_match": hostname_ok,
            "hostname_detail": hostname_detail,
            "verification_status": verification_status,
            "verification_error": verification_error,
        }

        context.ssl_info = metadata

        evidence = EvidenceResult(
            ev_type="raw",
            title="اطلاعات handshake و گواهی TLS",
            request_data=(
                f"TLS handshake\n"
                f"Host: {host}\n"
                f"Port: {port}\n"
                f"SNI: {host}"
            ),
            response_data=json.dumps(
                metadata,
                ensure_ascii=False,
                indent=2,
            ),
            extra_data=metadata,
        )

        findings: list[FindingResult] = []

        if verification_status == "failed":
            findings.append(
                self._make_finding(
                    title=(
                        "اعتبار گواهی TLS با Trust Store "
                        "پیش‌فرض تأیید نشد"
                    ),
                    description=(
                        "اتصال مستقل با "
                        "ssl.create_default_context() انجام شد، "
                        "اما اعتبارسنجی گواهی ناموفق بود. این "
                        "نتیجه می‌تواند به خودامضاشده بودن گواهی، "
                        "ناشناخته بودن CA، انقضا یا عدم تطابق نام "
                        "مربوط باشد. متن دقیق خطا در شواهد ذخیره "
                        "شده است."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CERTAIN,
                    cwe_id="CWE-295",
                    cvss_score=5.0,
                    impact=(
                        "اگر کلاینت‌ها نیز گواهی را به‌درستی "
                        "اعتبارسنجی نکنند، خطر MITM و شنود یا "
                        "تغییر ترافیک افزایش می‌یابد."
                    ),
                    remediation=(
                        "از گواهی صادرشده توسط CA معتبر و زنجیره "
                        "کامل استفاده کن. در محیط داخلی، CA "
                        "سازمانی را به Trust Store کلاینت‌ها اضافه "
                        "کن؛ غیرفعال‌کردن اعتبارسنجی راه‌حل نیست."
                    ),
                    location=target_url,
                    evidence=evidence,
                    evidence_summary=verification_error,
                )
            )

        if not hostname_ok:
            findings.append(
                self._make_finding(
                    title="نام هدف با SAN گواهی TLS تطابق ندارد",
                    description=(
                        "بررسی مستقل SAN نشان داد نام یا آدرس "
                        "هدف در گواهی تأیید نمی‌شود. حتی در صورت "
                        "اعتماد به CA داخلی، نام هدف نیز باید در "
                        "SAN گواهی وجود داشته باشد. "
                        f"جزئیات: {hostname_detail}"
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    cwe_id="CWE-297",
                    cvss_score=6.5,
                    impact=(
                        "کلاینت معتبر ممکن است اتصال را رد کند؛ "
                        "در صورت نادیده‌گرفتن خطا، خطر MITM ایجاد "
                        "می‌شود."
                    ),
                    remediation=(
                        "نام کامل DNS هدف را در dNSName SAN قرار "
                        "بده. برای هدف IP، آدرس را در iPAddress "
                        "SAN ثبت کن. wildcard فقط باید یک label "
                        " را پوشش دهد."
                    ),
                    location=target_url,
                    evidence=evidence,
                    evidence_summary=hostname_detail,
                )
            )

        if now < not_before:
            findings.append(
                self._make_finding(
                    title="دوره اعتبار گواهی TLS هنوز شروع نشده است",
                    description=(
                        "زمان فعلی سرور اسکنر پیش از "
                        f"{not_before.isoformat()} است که آغاز "
                        "دوره اعتبار گواهی اعلام شده."
                    ),
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CERTAIN,
                    cwe_id="CWE-298",
                    cvss_score=4.0,
                    impact="کلاینت‌ها ممکن است گواهی را رد کنند.",
                    remediation=(
                        "ساعت و NTP سرور هدف و اسکنر را بررسی کن "
                        "و در صورت نیاز گواهی را دوباره صادر کن."
                    ),
                    location=target_url,
                    evidence=evidence,
                    evidence_summary=(
                        f"not_valid_before={not_before.isoformat()}"
                    ),
                )
            )

        elif now > not_after:
            findings.append(
                self._make_finding(
                    title="گواهی TLS منقضی شده است",
                    description=(
                        "دوره اعتبار گواهی در "
                        f"{not_after.isoformat()} به پایان رسیده "
                        "و زمان فعلی اسکنر پس از آن است."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    cwe_id="CWE-298",
                    cvss_score=6.5,
                    impact=(
                        "مرورگرها و کلاینت‌ها اتصال را ناامن یا "
                        "نامعتبر اعلام می‌کنند."
                    ),
                    remediation=(
                        "گواهی و زنجیره آن را تمدید کن و تمدید "
                        "خودکار و مانیتورینگ تاریخ انقضا را فعال کن."
                    ),
                    location=target_url,
                    evidence=evidence,
                    evidence_summary=(
                        f"not_valid_after={not_after.isoformat()}"
                    ),
                )
            )

        if observed["version"] in OLD_TLS_VERSIONS:
            findings.append(
                self._make_finding(
                    title=(
                        f"پروتکل ناامن {observed['version']} "
                        "توسط سرور پشتیبانی می‌شود"
                    ),
                    description=(
                        "نسخه توافق‌شده TLS قدیمی و ناامن است. "
                        "SSLv2، SSLv3، TLS 1.0 و TLS 1.1 نباید "
                        "برای ارتباطات جدید استفاده شوند."
                    ),
                    severity=Severity.HIGH,
                    confidence=Confidence.CERTAIN,
                    cwe_id="CWE-327",
                    cvss_score=7.5,
                    impact=(
                        "احتمال ضعف‌های رمزنگاری و حملات "
                        "downgrade افزایش می‌یابد."
                    ),
                    remediation=(
                        "پروتکل‌های قدیمی را غیرفعال کن و حداقل "
                        "TLS 1.2 و ترجیحاً TLS 1.3 را فعال کن."
                    ),
                    location=target_url,
                    evidence=evidence,
                    evidence_summary=(
                        f"Negotiated protocol: {observed['version']}"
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
        cwe_id: str,
        cvss_score: float,
        impact: str,
        remediation: str,
        location: str,
        evidence: EvidenceResult,
        evidence_summary: str,
    ) -> FindingResult:
        return FindingResult(
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            category="tls",
            cwe_id=cwe_id,
            cvss_score=cvss_score,
            impact=impact,
            remediation=remediation,
            location=location,
            evidence_summary=evidence_summary,
            evidence=[evidence],
            is_exploited=False,
        )
