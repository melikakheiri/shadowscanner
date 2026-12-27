"""
ابزارهای مشترک تست‌های فعال (بدون نیاز به API یا ابزار بیرونی).

چند قانون که همه آنالایزرهای فعال باید رعایت کنند:
  • اگر پروفایل اسکن اجازه تست فعال نداده باشد (allow_active_checks=False)،
    آنالایزر باید بدون ارسال هیچ درخواست اضافه‌ای خارج شود.
  • پارامترهای کاربر با تغییر جزئی تست می‌شوند؛ بدنه درخواست دستکاری نمی‌شود.
  • پاسخ‌ها فقط تا سقف مشخص خوانده می‌شوند تا حافظه/زمان کنترل شود.

جدید در این patch: iter_targets / fetch_target — آنالایزرهای فعال علاوه بر
پارامترهای GET، فرم‌های POST کشف‌شده را هم تست می‌کنند (قبلاً discovered_forms
جمع می‌شد ولی هیچ تحلیل‌گری مصرفش نمی‌کرد).
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# سقف‌ها (کم و قابل پیش‌بینی، مثل هدف‌گیری «کم‌آزار» OpenHack)
MAX_URLS = 3          # چند URL در هر آنالایزر بررسی شود
MAX_PARAMS = 6        # از هر URL چند پارامتر
MAX_FORMS = 3         # چند فرم POST
MAX_REQUESTS = 30     # سقف کل درخواست‌های هر آنالایزر در یک اسکن
MAX_BODY = 20000      # حداکثر کاراکتر خوانده‌شده از هر پاسخ
FORM_PLACEHOLDER = "test"


def active_allowed(session: object) -> bool:
    """
    آیا پروفایل اسکن اجازه تست فعال می‌دهد؟
    ScopedHTTPClient پروفایل خود را روی attribute «profile» نگه می‌دارد.
    اگر شیء دیگری پاس داده شد (مثلاً در تست‌های واحد)، اجازه داده می‌شود.
    """
    profile = getattr(session, "profile", None)

    if profile is None:
        return True

    return bool(getattr(profile, "allow_active_checks", False))


def profile_name(session: object) -> str:
    profile = getattr(session, "profile", None)
    return str(getattr(profile, "name", "unknown"))


def with_param(url: str, param: str, value: str) -> str:
    """
    همان URL را با مقدار جایگزین/اضافه‌شده برای یک پارامتر برمی‌گرداند.
    بقیه پارامترها حفظ می‌شوند تا رفتار اپ عوض نشود.
    """
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)

    replaced = False
    result: list[tuple[str, str]] = []

    for key, val in pairs:
        if key == param:
            result.append((key, value))
            replaced = True
        else:
            result.append((key, val))

    if not replaced:
        result.append((param, value))

    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(result), "")
    )


def post_forms(context, limit: int = MAX_FORMS) -> list[dict]:
    """فرم‌های POST کشف‌شده با حداقل یک پارامتر."""
    forms = []

    for form in getattr(context, "discovered_forms", None) or []:
        method = str(form.get("method", "GET")).upper()
        params = [str(p) for p in (form.get("params") or [])]

        if method == "POST" and form.get("url") and params:
            forms.append({"url": form["url"], "method": "POST", "params": params})

        if len(forms) >= limit:
            break

    return forms


def has_testable_input(context) -> bool:
    return bool(getattr(context, "discovered_params", None)) or bool(post_forms(context))


def iter_targets(context, max_urls: int = MAX_URLS) -> list[dict]:
    """
    همه‌ی نقاط تزریق قابل تست: پارامترهای GET (تا MAX_URLS × MAX_PARAMS) و
    پارامترهای فرم‌های POST (تا MAX_FORMS × MAX_PARAMS).
    هر آیتم: {"url", "param", "method", "form", "label"}
    """
    targets: list[dict] = []

    for url, params in list((getattr(context, "discovered_params", None) or {}).items())[:max_urls]:
        for param in list(params)[:MAX_PARAMS]:
            targets.append(
                {"url": url, "param": str(param), "method": "GET", "form": None, "label": url}
            )

    for form in post_forms(context):
        for param in form["params"][:MAX_PARAMS]:
            targets.append(
                {
                    "url": form["url"],
                    "param": param,
                    "method": "POST",
                    "form": {name: FORM_PLACEHOLDER for name in form["params"]},
                    "label": f"{form['url']} (POST)",
                }
            )

    return targets


def body_for(target: dict, value: str | None) -> dict | None:
    """بدنه‌ی فرم POST با مقدار تست در پارامتر هدف (None = مقدار پایه)."""
    if target["method"] != "POST":
        return None

    data = dict(target["form"] or {})
    data[target["param"]] = target["form"].get(target["param"], FORM_PLACEHOLDER) if value is None else value
    return data


async def fetch_target(session, target: dict, value: str | None):
    """
    ارسال درخواست تست: GET با پارامتر جایگزین‌شده، یا POST با بدنه‌ی فرم.
    value=None یعنی درخواست پایه (بدون تزریق).
    """
    if target["method"] == "POST":
        return await session.request("POST", target["url"], data=body_for(target, value))

    if value is None:
        return await session.get(target["url"])

    return await session.get(with_param(target["url"], target["param"], value))


def describe_request(target: dict, value: str | None) -> str:
    """متن قابل نمایش درخواست برای شواهد."""
    if target["method"] == "POST":
        body = body_for(target, value) or {}
        encoded = "&".join(f"{k}={v}" for k, v in body.items())
        return f"POST {target['url']}\n{encoded}"

    if value is None:
        return f"GET {target['url']}"

    return f"GET {with_param(target['url'], target['param'], value)}"


def body_of(response: object) -> str:
    """بدنه پاسخ را تا سقف MAX_BODY برمی‌گرداند؛ در خطا رشته خالی."""
    text = getattr(response, "text", "") or ""
    return text[:MAX_BODY]


def status_of(response: object) -> int:
    return int(getattr(response, "status_code", 0) or 0)


def header_of(response: object, name: str) -> str:
    """خواندن هدر بدون حساسیت به بزرگی/کوچکی حروف (Location / location / LOCATION)."""
    headers = getattr(response, "headers", None) or {}
    wanted = name.lower()

    try:
        items = headers.items()
    except AttributeError:
        return ""

    for key, value in items:
        if str(key).lower() == wanted:
            return str(value)

    return ""


def length_differs(a: str, b: str, threshold: float = 0.2) -> bool:
    """آیا طول دو پاسخ به‌طور معناداری متفاوت است؟"""
    if not a or not b:
        return bool(a) != bool(b)

    longest = max(len(a), len(b))
    return abs(len(a) - len(b)) / longest >= threshold


def is_external_location(location: str, target_url: str) -> bool:
    """
    آیا مقصد Redirect بیرون از دامنه هدف است؟
    Location های نسبی داخلی محسوب می‌شوند.
    """
    loc = (location or "").strip()

    if not loc:
        return False

    if loc.startswith("//"):
        return True

    if loc.lower().startswith(("http://", "https://")):
        target_host = (urlsplit(target_url).hostname or "").lower()
        loc_host = (urlsplit(loc).hostname or "").lower()
        return bool(loc_host) and loc_host != target_host

    return False
