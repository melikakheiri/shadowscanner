from core.scan_policy import (
    ScopeGuard,
    ScopeViolation,
    get_scan_profile,
)


scope = ScopeGuard.from_target(
    "https://example.com:8443/app",
    {
        "allowed_path_prefixes": ["/app"],
        "allow_subdomains": False,
    },
)

assert scope.validate_url(
    "https://example.com:8443/app"
) == "https://example.com:8443/app"

assert scope.validate_url(
    "https://example.com:8443/app/users?id=1"
) == "https://example.com:8443/app/users?id=1"

blocked_urls = [
    # تغییر Scheme
    "http://example.com:8443/app",
    # تغییر Port
    "https://example.com:9443/app",
    # Subdomain غیرمجاز
    "https://sub.example.com:8443/app",
    # مسیر خارج از Scope
    "https://example.com:8443/other",
    # تلاش برای فریب با پسوند دامنه
    "https://example.com.evil.invalid:8443/app",
    # تلاش برای خروج از مسیر با Dot Segment
    "https://example.com:8443/app/../other",
    "https://example.com:8443/app/%2e%2e/other",
]

for url in blocked_urls:
    try:
        scope.validate_url(url)
    except ScopeViolation:
        continue

    raise AssertionError(
        f"Out-of-scope URL was allowed: {url}"
    )

safe_profile = get_scan_profile({})
assert safe_profile.name == "safe"
assert safe_profile.allow_active_checks is False
assert safe_profile.allow_external_engines is False

lab_profile = get_scan_profile({"profile": "lab-active"})
assert lab_profile.allow_active_checks is True

print("ScanPolicy checks: OK")