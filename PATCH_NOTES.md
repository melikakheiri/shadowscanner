# پچ انجین ShadowScanner — فاز ۱ و ۲ (بدون API، بدون هزینه)

این پوشه نسخه‌ی توسعه‌یافته‌ی بخش‌هایی از بک‌اند شماست که با معماری OpenHack
هم‌راستاست، ولی **هیچ مدل زبانی یا سرویس ابری در آن استفاده نمی‌شود**.
همه‌چیز قاعده‌ای (rule-based) و داخل کد خودتان است.

> منبع الهام: `openhackai/OpenHack` → `src/harnesses/code-scanning/`
> (روبریك شدت، قالب PoC، خط لوله planner→research→validate→judge→proof)
> که اینجا به‌جای مدل زبانی، با نگاشت ثابت و امضای محتوا پیاده شده است.

---

## ۱) فایل‌های جدید (کپی کنید)

```
backend/
├── core/
│   ├── severity_rubric.py     ← روبریك ثابت شدت (معادل SEVERITY_RUBRIC)
│   ├── poc_templates.py       ← قالب PoC برای هر CWE (اجرا نمی‌شود)
│   ├── finding_factory.py     ← ساخت FindingResult با شدت/CWE/CVSS/PoC
│   ├── probe_utils.py         ← ابزار مشترک تست فعال + سقف درخواست
│   └── engagement.py          ← تأیید مجوز + هدر X-ShadowScan-Engagement
├── analyzers/
│   ├── content_discovery.py   ← فاز discovery: کشف لینک/فرم/پارامتر
│   ├── info_disclosure.py     ← فاز analysis: افشای .env/.git/server-status/…
│   ├── http_methods.py        ← فاز analysis: متدهای HTTP و TRACE
│   ├── sqli.py                ← فاز vuln_testing: SQLi (خطا + Boolean)
│   ├── xss.py                 ← فاز vuln_testing: XSS بازتابی
│   └── open_redirect.py       ← فاز vuln_testing: Open Redirect
├── models/triage.py           ← جدول finding_triage (تری‌اژ)
├── api/routes/triage.py       ← API تری‌اژ و اینباکس یافته‌ها
├── main.py                    ← نسخه به‌روز main.py (روت تریاژ اضافه شد)
└── tests/test_engine.py       ← ۵۳ تست آفلاین (بدون شبکه/دیتابیس)
```

`analyzers/base.py` فقط کپی دست‌نخورده‌ی فایل خودتان است (برای تست آفلاین).

### دستور کپی

```bash
# از ریشه پچ
cp -r shadowscanner/backend/core/*      <repo>/backend/core/
cp -r shadowscanner/backend/analyzers/* <repo>/backend/analyzers/
cp -r shadowscanner/backend/models/*    <repo>/backend/models/
cp -r shadowscanner/backend/api/routes/triage.py <repo>/backend/api/routes/
cp -r shadowscanner/backend/tests       <repo>/backend/
cp shadowscanner/backend/main.py        <repo>/backend/main.py
```

نکته: `requirements.txt` عوض نمی‌شود؛ هیچ پکیج جدیدی لازم نیست.

---

## ۲) سه ویرایش کوچک دستی

### الف) `backend/core/scoped_http.py` — هدر نشانگر ترافیک

۱. بالای فایل:

```python
from core.engagement import merge_marker_headers
```

۲. به `__init__` اضافه کنید (کنار `verify`):

```python
        verify: bool = False,
        engagement_id: str | None = None,
```

و در بدنه‌ی `__init__`:

```python
        self.engagement_id = engagement_id
```

۳. در `request`، درست در جایی که درخواست به httpx داده می‌شود:

```python
            response = await self._client.request(
                current_method,
                current_url,
                headers=merge_marker_headers(headers, self.engagement_id),
                follow_redirects=False,
                **request_kwargs,
            )
```

`merge_marker_headers` مقدار جعلی تست‌کننده را بازنویسی می‌کند (همان رفتار
proxy در OpenHack). چون پیش‌فرض `engagement_id=None` است، هیچ فراخوانی
قدیمی نمی‌شکند.

### ب) `backend/core/orchestrator.py` — پاس دادن engagement

در `run()`، بلوک `async with ScopedHTTPClient(...)`:

```python
            engagement_id = (self.config.get("_engagement") or {}).get("id")

            async with ScopedHTTPClient(
                scope=scope,
                profile=profile,
                timeout=timeout,
                verify=False,
                engagement_id=engagement_id,
            ) as http_session:
```

### ج) `backend/api/routes/scans.py` — تأیید مجوز اجباری

۱. importها:

```python
from core.engagement import AuthorizationError, require_authorization
```

۲. به `ScanStart` اضافه کنید:

```python
class ScanStart(BaseModel):
    target_id: uuid.UUID
    scan_type: str = "full"
    auth_config_id: uuid.UUID | None = None
    config: dict = {}
    authorized_by: str | None = None   # نام تأییدکننده مجوز
    confirmed: bool = False            # باید True باشد
```

۳. در `start_scan`، بعد از بررسی وجود هدف:

```python
    # بدون مجوز، هیچ اسکنی شروع نمی‌شود (Safeguard)
    try:
        engagement = require_authorization(
            authorized_by=data.authorized_by,
            confirmed=data.confirmed,
            target=target.base_url,
        )
    except AuthorizationError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    scan_config = dict(data.config or {})
    scan_config["_engagement"] = {
        "id": engagement.id,
        "authorized_by": engagement.authorized_by,
        "scope": engagement.scope,
        "confirmed": True,
    }
```

۴. در همان تابع، `Scan(... config=data.config)` → `config=scan_config` و در
`background_tasks.add_task(_run_scan_background, ..., config=scan_config)`.

بعد از این تغییر، فراخوانی‌کننده‌ها (فرانت‌اند/CLI) باید این دو فیلد را بفرستند:

```json
{ "target_id": "…", "authorized_by": "مدیر سیستم", "confirmed": true,
  "config": { "profile": "lab-active" } }
```

---

## ۳) اجرا و تست

```bash
cd backend
python tests/test_engine.py                              # ۵۳ تست آفلاین — بدون شبکه، دیتابیس یا API
python -m unittest discover -s tests -p "test_engine.py" -v   # همان تست‌ها از طریق unittest
```

خروجی مورد انتظار: `53/53 تست موفق`.

> روی ویندوز ممکن است دستور `python3` وجود نداشته باشد؛ از `python` یا `py -3` استفاده کنید.
> این تست‌ها فقط از کتابخانه استاندارد پایتون استفاده می‌کنند؛ **نیازی به `pip install -r requirements.txt`
> یا دیتابیس نیست** (حتی با `python -I -S` هم اجرا می‌شوند).

برای تست کامل با دیتابیس:

```bash
docker-compose up -d postgres backend
curl -X POST localhost:8000/api/scans/start -H 'Content-Type: application/json' \
  -d '{"target_id":"<id>","authorized_by":"tester","confirmed":true,"config":{"profile":"lab-active"}}'
curl localhost:8000/api/triage/
```

### فعال‌کردن تست‌های فعال (SQLi/XSS/Open Redirect)

آنه‌ها فقط وقتی اجرا می‌شوند که پروفایل اسکن `allow_active_checks=True` باشد:

```bash
config: {"profile": "lab-active"}   # پیش‌فرض: safe (فقط پسیو)
```

اگر پروفایل `safe` باشد، هیچ درخواست اضافه‌ای ارسال نمی‌شود (تست هم همین را
بررسی می‌کند). سقف‌ها در `core/probe_utils.py` تعیین شده‌اند:
`MAX_URLS=3، MAX_PARAMS=6، MAX_REQUESTS=30`.

ترتیب فازها:

| فاز | تحلیلگرها | نوع |
|---|---|---|
| discovery | `content_discovery` + کشف‌های خودتان | پسیو |
| analysis | `headers`, `tls`, `cors`, `cookie` + `info_disclosure`, `http_methods` | پسیو |
| vuln_testing | `sqli`, `xss`, `open_redirect` | فعال (فقط با `lab-active`) |

---

## ۴) معماری جدید انجین (خلاصه)

```
ScopedHTTPClient  ── هدر X-ShadowScan-Engagement (engagement_id)
        │
        ▼
Orchestrator ── discovery → analysis → vuln_testing
        │
        ├── ContentDiscoveryAnalyzer  → context.discovered_params / forms / urls
        ├── SensitiveFileExposureAnalyzer / HttpMethodsAnalyzer
        └── SqlInjectionAnalyzer / ReflectedXssAnalyzer / OpenRedirectAnalyzer
                │
                ▼
        core.finding_factory.make_finding(...)
                ├── severity_rubric.get_rubric(category, cwe)   ← روبریك ثابت
                └── poc_templates.render_poc(cwe, target, …)    ← PoC (اجرا نمی‌شود)
                │
                ▼
        Finding + Evidence (ev_type: request / response / diff / poc)
                │
                ▼
        models/triage.py  ←  open / resolved / dismissed + validated / rejected / uncertain
```

معادل‌های OpenHack:

| OpenHack | ShadowScanner (پچ) |
|---|---|
| `SEVERITY_RUBRIC` + judge | `core/severity_rubric.py` |
| proof agent (نوشتن PoC) | `core/poc_templates.py` |
| validator/challenge | `core/finding_factory.py` + امضای محتوا در هر آنالایزر |
| `inventory`/`coverage` | `analyzers/content_discovery.py` |
| pentest safeguards (مجوز + هدر) | `core/engagement.py` + `scoped_http.py` |
| triage (`open/resolved/dismissed`) | `models/triage.py` + `api/routes/triage.py` |
| ScopeGuard / egress proxy | `core/scan_policy.py` + `ScopedHTTPClient` (خودتان داشتید) |

---

## ۵) نکات امنیتی مهم

1. **فایل `.env` در ریپوی عمومی شما commit شده است** (فایل ریشه‌ی ریپو، ۱۳۱ بایت).
   مقادیر فعلی‌اش فقط تنظیمات DB و اسکنر است و کلید ثالثی ندارد، ولی:
   ```bash
   git rm --cached .env
   printf '.env\n.env.*\n__pycache__/\n*.pyc\n' >> .gitignore
   git add .gitignore && git commit -m "chore: stop tracking .env"
   ```
   و رمز `DATABASE_URL` را عوض کنید (در `docker-compose.yml` هم هست:
   `shadowscan123`). دقت کنید که حذف از تاریخچه لازم است:
   `git filter-repo --invert-paths --path .env` (یا BFG).
2. پچ هیچ‌جا مقدار سکرت را در گزارش ذخیره نمی‌کند؛ در `.env` فقط **نام کلیدها**
   ثبت می‌شود (`_redact_env`).
3. تست‌های فعال فقط با پروفایل `lab-active` و فقط داخل Scope ارسال می‌شوند.

---

## ۶) قدم‌های بعدی (فازهای ۳ تا ۷)

| فاز | موضوع | وضعیت |
|---|---|---|
| ۱ | گسترش انجین قاعده‌ای (۶ آنالایزر جدید) | ✅ همین پچ |
| ۲ | روبریك شدت + PoC خودکار | ✅ همین پچ |
| ۳ | تریاژ و اینباکس یافته‌ها (API + جدول) | ✅ همین پچ |
| ۴ | اسکن سورس‌کد (مثل `code-scanning` OpenHack) | ⏳ بعدی |
| ۵ | داشبورد وب (Next.js/React) روی همین API | ⏳ |
| ۶ | دستیار قاعده‌ای (بدون API) | ⏳ |
| ۷ | CLI (`shadowscan scan`) + اتصال اختیاری Ollama | ⏳ |
