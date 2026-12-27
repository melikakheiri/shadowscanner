"""
سقفهای انجین اسکن — تک‌مبعهد برای مقادیری که قبلاً در config.py / .env.example
تعریف می‌شدند ولی هیچجا خوانده نمی‌شدند (RATE_LIMIT، MAX_WORKERS، MAX_CRAWL_DEPTH).

این ماژول عمداً فقط به کتابخانه استاندارد وابسته است تا در تستهای آفلاین
هم قابل اجرا باشد. orchestrator مقدار نهایی را از اینجا میگیرد.
"""

from __future__ import annotations

# مقادیر پیش‌فرض (هم‌نام با کلیدهای .env.example)
DEFAULT_RATE_LIMIT = 10.0      # درخواست بر ثانیه (برای هر اسکن)
DEFAULT_MAX_CONCURRENCY = 5    # حداکثر درخواست همزمان (MAX_WORKERS)
DEFAULT_CRAWL_DEPTH = 2        # عمق کرال (MAX_CRAWL_DEPTH)
DEFAULT_CRAWL_URLS = 20        # حداکثر URL کشف‌شده در هر اسکن
PASSIVE_CRAWL_URLS = 10        # سقف کوچکتر وقتی پروفایل تست فعال ندارد

# سقفهای سخت: هیچ تنظیماتی نمی‌تواند اسکن را به ابزار فشار تبدیل کند
HARD_MAX_RATE_LIMIT = 200.0
HARD_MAX_CONCURRENCY = 50
HARD_MAX_CRAWL_DEPTH = 10
HARD_MAX_CRAWL_URLS = 200


class LimitError(ValueError):
    """مقدار سقف نامعتبر است."""


def _positive(value, default: float, name: str, minimum: float = 0.1) -> float:
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise LimitError(f"{name} must be a number") from exc
    if number < minimum:
        raise LimitError(f"{name} must be >= {minimum}")
    return number


def _int_at_least(value, default: int, name: str, minimum: int = 1) -> int:
    if value is None:
        return default
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise LimitError(f"{name} must be an integer") from exc
    if number < minimum:
        raise LimitError(f"{name} must be >= {minimum}")
    return number


def engine_limits(
    config: dict | None = None,
    settings: dict | None = None,
    allow_active_checks: bool = False,
) -> dict:
    """
    سقفهای نهایی اسکن را از سه منبع (اولویت از راست به چپ) میسازد:
      config["rate_limit"] / config["max_workers"] / config["crawl"]
      settings (از Settings خوانده شده: rate_limit، max_workers، max_crawl_depth)
      مقادیر پیش‌فرض این ماژول
    """
    config = dict(config or {})
    settings = dict(settings or {})
    crawl = dict(config.get("crawl") or {})

    rate_limit = _positive(
        config.get("rate_limit", settings.get("rate_limit")),
        DEFAULT_RATE_LIMIT,
        "rate_limit",
    )
    max_concurrency = _int_at_least(
        config.get("max_workers", settings.get("max_workers")),
        DEFAULT_MAX_CONCURRENCY,
        "max_workers",
    )
    max_depth = _int_at_least(
        crawl.get("max_depth", settings.get("max_crawl_depth")),
        DEFAULT_CRAWL_DEPTH,
        "crawl.max_depth",
    )
    max_urls = _int_at_least(
        crawl.get("max_urls", settings.get("max_crawl_urls")),
        DEFAULT_CRAWL_URLS,
        "crawl.max_urls",
    )

    if not allow_active_checks:
        # پروفایل پسیو: کرال سبکتر
        max_urls = min(max_urls, PASSIVE_CRAWL_URLS)

    return {
        "rate_limit": min(rate_limit, HARD_MAX_RATE_LIMIT),
        "max_concurrency": min(max_concurrency, HARD_MAX_CONCURRENCY),
        "crawl": {
            "enabled": bool(crawl.get("enabled", True)),
            "max_depth": min(max_depth, HARD_MAX_CRAWL_DEPTH),
            "max_urls": min(max_urls, HARD_MAX_CRAWL_URLS),
        },
    }
