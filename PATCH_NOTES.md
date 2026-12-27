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
| ۴ | اسکن سورس‌کد قاعده‌ای (inventory → rules → validate → dedupe) | ✅ همین پچ |
| ۵ | داشبورد وب استاتیک (بدون Node/build، سرو شده توسط FastAPI) | ✅ همین پچ |
| ۶ | دستیار قاعده‌ای (پارسر intent + پاسخ از دیتابیس، بدون API) | ✅ همین پچ |
| ۷ | CLI (`shadowscan scan`) + اتصال اختیاری Ollama | ⏳ |


---

# فاز ۴ — اسکن سورس‌کد (قاعده‌ای، بدون API)

معادل `src/harnesses/code-scanning/` در OpenHack، ولی به‌جای مدل زبانی از
**الگوهای ثابت + روبریك ثابت + قالب PoC** استفاده می‌کند. کد هرگز اجرا نمی‌شود.

## فایل‌های جدید

```
backend/
├── core/
│   ├── source_inventory.py     ← inventory: پیمایش، ignore، سقف‌ها، تشخیص زبان
│   ├── source_rules.py         ← ۳۵ قاعده برای Python/JS/TS/PHP/Java/Go
│   ├── source_scanner.py       ← خط لوله: rules → validate → dedupe → report
│   └── source_orchestrator.py  ← ذخیره در scans/findings/evidence + phase/log
├── api/routes/source_scans.py  ← /api/source-scans/* (start, list, rules, detail)
└── tests/test_source_scan.py   ← ۵۸ تست آفلاین (بدون شبکه/دیتابیس)
```

ویرایش‌ها: `main.py` (ثبت روت)، `core/severity_rubric.py` (۱۱ دسته جدید سورس)،
`core/poc_templates.py` (تابع `render_source_poc`).

## API

```bash
# فهرست قواعد
curl localhost:8000/api/source-scans/rules

# شروع اسکن — تأیید مجوز اجباری است (Safeguard)
curl -X POST localhost:8000/api/source-scans/start -H 'Content-Type: application/json' -d '{
  "path": "/abs/path/to/project",
  "authorized_by": "tester",
  "confirmed": true,
  "config": { "limits": { "max_files": 500 } }
}'

# وضعیت و یافته‌ها
curl localhost:8000/api/source-scans/<scan_id>
curl "localhost:8000/api/findings/?scan_id=<scan_id>"
curl localhost:8000/api/triage/            # یافته‌های سورس هم در اینباکس هستند
```

یافته‌ها در همان جدول‌های `findings`/`evidence` ذخیره می‌شوند
(`scan_type="source"`, `location="path:line"`)، پس تریاژ و اینباکس بدون تغییر کار می‌کنند.
برای هر مسیر یک ردیف `Target` با `base_url = file://<abs path>` ساخته می‌شود.

## قواعد (۳۵ مورد)

| زبان | نمونه قواعد |
|---|---|
| Python | SQLi با f-string/format، `os.system`/`shell=True`، `eval/exec`، `pickle/yaml.load`، `verify=False`، `hashlib.md5`، `random` برای توکن، `debug=True`، `render_template_string`، `open(request…)` |
| JS/TS | `eval`/`new Function`، `innerHTML`/`dangerouslySetInnerHTML`، `exec(` با template، SQL با `${}`، سکرت ثابت، `rejectUnauthorized:false`، `createHash("md5")`، `Math.random` توکن، CORS `*`، JWT `algorithms:["none"]`/`jwt.decode`، `sendFile(req…)` |
| PHP | SQLi با `$_GET`، `system/shell_exec/exec`، `eval/assert`، `echo $_GET`، `include $_GET`، `unserialize`، `md5($password)` |
| Java | `Runtime.exec`، `createStatement().executeQuery("…"+`، `new ObjectInputStream`، سکرت ثابت |
| Go | `exec.Command("sh","-c"…)`، `db.Query(fmt.Sprintf…)`، `InsecureSkipVerify:true`، `md5.New` |
| همه | کلید خصوصی PEM، `AKIA…` (AWS)، `ghp_…`/`github_pat_…`، `xoxb-…` (Slack)، URL پایگاه داده با رمز |

## قواعد ایمنی و کاهش مثبت کاذب

- **کد اجرا نمی‌شود**؛ PoC فقط متن بازتولید دستی است (`executed: False`).
- **سکرت‌ها redact می‌شوند**: در گزارش فقط `[REDACTED]` دیده می‌شود، نه مقدار واقعی.
- سکرت‌ها در مسیرهای تست (`tests/`, `__tests__/`, `*.test.*`, `*_test.py`) گزارش نمی‌شوند.
- خطوطی که از `process.env` / `os.environ` می‌خوانند یا مقدارشان placeholder است نادیده گرفته می‌شوند.
- `pytest`-style: هر خط حداکثر یک یافته برای هر CWE (dedupe روی path+line+cwe).
- فایل‌های minified (خط بلندتر از ۳۰۰۰ کاراکتر) و باینری بررسی نمی‌شوند.
- سقف‌ها: `max_files=2000`، `max_file_bytes=512KB`، `max_total_bytes=8MB` — قابل تنظیم از `config.limits`.
- ریشه دیسک یا مسیرهای خیلی سطح‌بالا رد می‌شوند؛ symlink دنبال نمی‌شود و هر فایل باید داخل ریشه بماند.

## اجرای تست‌ها

```bash
cd backend
python tests/test_source_scan.py
python -m unittest discover -s tests -p "test_source_scan.py" -v
```
خروجی مورد انتظار: `58/58 تست موفق` (در کنار `53/53` فازهای قبل).


---

# فاز ۵ — داشبورد وب (بدون Node، بدون build)

داشبورد به‌صورت فایل‌های استاتیک در `backend/static/dashboard/` است و خودِ FastAPI
آن را سرو می‌کند. نه Node لازم است، نه مرحله build، نه هیچ وابستگی جدید در
`requirements.txt`.

## فایل‌های جدید

```
backend/
├── static/dashboard/
│   ├── index.html      ← اسکلت صفحه (RTL، فارسی)
│   ├── styles.css      ← تم تیره و ریسپانسیو
│   └── app.js          ← منطق داشبورد (vanilla JS، بدون کتابخانه)
├── tests/test_dashboard.py   ← ۳۶ تست آفلاین
└── api/routes/findings.py    ← اصلاح باگ lazy-load در GET /api/findings/{id}
```

ویرایش `main.py`:

```python
DASHBOARD_DIR = Path(__file__).parent / "static" / "dashboard"

if DASHBOARD_DIR.is_dir():
    app.mount("/dashboard", StaticFiles(directory=str(DASHBOARD_DIR), html=True), name="dashboard")

    @app.get("/", include_in_schema=False)
    async def dashboard_redirect():
        return RedirectResponse(url="/dashboard/")
```

## آدرس

```
http://localhost:8000/dashboard/     ← داشبورد
http://localhost:8000/               ← ریدایرکت به داشبورد
http://localhost:8000/docs           ← Swagger API
```

## صفحات

| صفحه | چه می‌کند | endpointها |
|---|---|---|
| نمای کلی | کارت‌های آماری، نمودار میله‌ای توزیع شدت، اسکن‌های اخیر | `/api/triage/`, `/api/scans/`, `/api/source-scans/`, `/api/targets/` |
| یافته‌ها | اینباکس با فیلتر شدت/وضعیت/اعتبارسنجی/اسکن، کپی برای ایجنت | `/api/triage/`, `/api/findings/{id}`, `PATCH /api/triage/{id}` |
| اسکن‌های وب | فرم شروع اسکن (هدف، پروفایل، تأیید مجوز)، تاریخچه، لغو، پرش به یافته‌ها | `POST /api/scans/start`, `DELETE /api/scans/{id}` |
| اسکن سورس‌کد | فرم شروع با مسیر و سقف فایل، خلاصه قواعد، جزئیات اسکن + یافته‌ها | `POST /api/source-scans/start`, `GET /api/source-scans/{id}`, `/rules` |
| هدف‌ها | ساخت/حذف هدف با دامنه و مسیرهای مجاز (`ScopeGuard`) | `GET/POST/DELETE /api/targets/` |

پنجره جزئیات یافته: شدت/CWE/دسته/اطمینان، توضیح، Impact، راه اصلاح، شواهد
(`code` / `response` / `poc` / …) و کنترل‌های تری‌اژ (وضعیت، اعتبارسنجی، یادداشت).

## ویژگی‌های پیاده‌سازی

- **بدون CDN**: هیچ فونت/اسکریپت بیرونی لود نمی‌شود؛ کاملاً آفلاین کار می‌کند.
- **بدون `onclick` درون‌خطی**: همه تعامل‌ها با delegation روی `data-action`.
- **XSS-safe**: هر ورودی از API با `esc()` کدگذاری می‌شود (یافته‌ها/شواهد
  مهاجم‌محورند و نباید HTML ما را بشکنند).
- **Safeguard در UI**: بدون تیک «تأیید مجوز» و نام تأییدکننده، دکمه شروع اسکن
  درخواست نمی‌فرستد؛ هشدار قرمز روی فرم‌ها تکرار شده است.
- **polling سبک** (۵ ثانیه) فقط برای فهرست اسکن‌ها/نمای کلی، بدون دست‌زدن به
  مقادیر فرم‌ها.
- **هیچ کلید/سکرتی** در داشبورد نیست؛ همه‌چیز از همان API محلی خوانده می‌شود.

## اصلاح باگ قبلی (ضروری برای داشبورد)

`GET /api/findings/{id}` در حالت async خطای `MissingGreenlet` می‌داد، چون
`FindingDetailResponse.model_validate(finding)` رابطه‌ی `evidences` را lazy-load
می‌کرد. اصلاح در `api/routes/findings.py`: فیلدهای پایه با
`FindingResponse.model_validate(...).model_dump()` خوانده می‌شوند و `evidences`
از همان کوئری `select(Evidence)` پر می‌شود.

## تست‌ها

```bash
cd backend
python tests/test_dashboard.py                 # ۳۶/۳۶
python tests/test_source_scan.py               # ۵۸/۵۸
python tests/test_engine.py                    # ۵۳/۵۳
python -m unittest discover -s tests -p "test_*.py"
```

تست‌های داشبورد بررسی می‌کنند: وجود دارایی‌ها، نبود منبع بیرونی، پوشش همه
`data-action`‌ها توسط handlerها، وجود همه شناسه‌های `$('#…')` در HTML/قالب‌ها،
پوشش endpointهای API، وجود `esc()`، نبود `onclick`، mount شدن در `main.py` و
کلاس‌های رنگی شدت‌ها.

## تست سرتاسری دستی (که انجام شد)

با `TestClient` و یک دیتابیس واقعی PostgreSQL:

1. `POST /api/source-scans/start` روی یک پروژه نمونه → `status=completed`
2. ۵ یافته (`critical: 3، high: 1، medium: 1`) با CWE و محل درست
3. `GET /api/triage/` → همه در اینباکس، `open: 5`
4. `GET /api/findings/{id}` → شواهد `code` + `poc`
5. `PATCH /api/triage/{id}` با `resolved/validated` → `200`
6. `GET /dashboard/` → `200`، `GET /` → `307 → /dashboard/`

> اگر بک‌اند را داخل Docker اجرا می‌کنید، مسیر اسکن سورس باید داخل کانتینر
> قابل دسترسی باشد (یک volume مانت کنید) وگرنه از `path` محلی استفاده کنید که
> در همان محیط دیده می‌شود.


---

# فاز ۶ — دستیار قاعده‌ای (بدون مدل زبانی، بدون API)

معادل صفحه‌ی «OpenHack Assistant»، ولی «مغز» آن یک پارسر کلمه‌کلیدی است که پاسخ
را از داده‌های واقعی دیتابیس می‌سازد. هیچ کلید API، هیچ سرویس بیرونی و هیچ
هزینه‌ای ندارد.

## فایل‌های جدید

```
backend/
├── core/assistant.py          ← پارسر intent + سازنده پاسخ (بدون DB/شبکه)
├── api/routes/assistant.py    ← /api/assistant/suggestions و /api/assistant/ask
└── tests/test_assistant.py    ← ۹۹ تست آفلاین
```

ویرایش‌ها: `main.py` (ثبت روت)، `static/dashboard/{index.html,styles.css,app.js}`
(صفحه گفتگو).

## API

```bash
# پرسش‌های پیشنهادی
curl localhost:8000/api/assistant/suggestions

# پرسش
curl -X POST localhost:8000/api/assistant/ask -H 'Content-Type: application/json' \
  -d '{"question": "یافته‌های بحرانی چیست؟"}'
```

پاسخ:

```json
{
  "intent": "critical",
  "text": "۲ یافته با فیلتر «بحرانی» پیدا شد: ...",
  "items": [ { "finding_id": "...", "severity": "critical", "cwe_id": "CWE-78", "location": "src/app.js:3", ... } ],
  "suggestions": ["وضعیت این یافته‌ها را نشان بده", "راه اصلاح بده", "آخرین اسکن‌ها"],
  "links": [ { "label": "فیلترهای اینباکس", "href": "#/findings" } ]
}
```

## intentهای پشتیبانی‌شده (۱۴ مورد)

| پرسش نمونه | intent | پاسخ |
|---|---|---|
| «چند یافته باز دارم؟» / «خلاصه وضعیت» | `summary` | شمارش کل/باز/تأییدشده + توزیع شدت + تعداد اسکن‌ها |
| «یافته‌های بحرانی چیست؟» | `critical` | فیلتر `critical` + راهنمای اولویت |
| «یافته‌های بالا / متوسط / کم» | `severity` | فیلتر شدت (مرتب‌شده بر اساس شدت و risk_score) |
| «سکرت‌ها را نشان بده» / «SQL را نشان بده» | `severity` | فیلتر دسته (سکرت/SQLi/XSS/…) |
| «یافته‌های باز را نشان بده» | `findings` | فیلتر وضعیت تری‌اژ |
| «جزئیات یافته aaa11111» | `finding_detail` | جزئیات یافته با شناسه کوتاه ۸ کاراکتری |
| «راه اصلاح بده» | `how_to_fix` | ۳ یافته باز اولویت‌دار + remediation از روبریك |
| «آخرین اسکن‌ها» | `scans` | لیست اسکن‌های وب با وضعیت و پروفایل |
| «آخرین اسکن‌های سورس» | `source_scans` | لیست اسکن‌های سورس با تعداد یافته/فایل |
| «قواعد اسکن سورس چیست؟» | `rules` | تعداد و زبان قواعد ثابت |
| «تری‌اژ یافته‌ها» | `triage` | شمارش باز/حل‌شده/ردشده |
| «چطور اسکن شروع کنم؟» | `start_scan` | راهنمای گام‌به‌گام + لینک به فرم‌ها |
| «راهنمایی کن» / ورودی خالی | `help` | نمونه پرسش‌ها |
| هر چیز دیگر | `unknown` | پیام «متوجه نشدم» + نمونه‌ها |

## قواعد طراحی

- **فقط خواندن**: دستیار هیچ وضعیت/تری‌اژ/اسکنی را تغییر نمی‌دهد. تغییر وضعیت
  فقط از دکمه‌های اینباکس و با کلیک کاربر انجام می‌شود (همان رویکرد OpenHack که
  اقدام‌ها پشت کارت تأیید بودند).
- **بدون نشت**: هیچ کلید/سکرتی در پاسخ‌ها نوشته نمی‌شود؛ متن پاسخ‌ها از
  داده‌های دیتابیس (که خودشان از پیش redact شده‌اند) ساخته می‌شود.
- **پاسخ‌ها همیشه ساخت‌یافته‌اند**: `text` برای نمایش، `items` برای کلیک روی
  یافته (باز کردن modal)، `links` برای پرش به صفحات داشبورد.
- **چشم‌پوشی از نیم‌فاصله**: «تری‌اژ» و «تری اژ» هر دو یکسان شناخته می‌شوند.
- **مقاوم در برابر خطا**: خطای پردازش هرگز UI را نمی‌شکند؛ پاسخ محترمانه با
  پیشنهاد نمونه برمی‌گردد.

## صفحه گفتگو در داشبورد

`#/assistant` — حباب‌های گفتگو (کاربر/دستیار)، دکمه‌های پرسش پیشنهادی، ورودی
متنی با ارسال با Enter، «پاک‌کردن گفتگو»، نمایش یافته‌های پیشنهادی به‌صورت
کارت کلیک‌پذیر (باز کردن modal یافته) و لینک‌های پرش به اینباکس/فرم‌ها.
همه خروجی‌ها با `esc()` کدگذاری می‌شوند.

## تست‌ها

```bash
cd backend
python tests/test_assistant.py     # ۹۹/۹۹
```

پوشش: پارس ۱۵句式 (فارسی/انگلیسی)، خلاصه، فیلتر شدت/دسته/وضعیت، جزئیات یافته با
شناسه کوتاه، راه اصلاح، لیست اسکن‌ها/سورس، قواعد، تری‌اژ، راهنمای شروع اسکن،
ورودی نامفهوم/خالی، نبود نشت سکرت، ساختار پاسخ، و سیم‌کشی داشبورد/main.py.

## تست سرتاسری (انجام شد)

با `TestClient` و PostgreSQL واقعی روی پروژه نمونه:

```
یافته‌های بحرانی چیست؟      → intent=critical  items=2
سکرت‌ها را نشان بده         → intent=severity  (فیلتر hardcoded_secret؛ چون مقدار placeholder بود، صفر یافته و درست است)
یافته‌های باز را نشان بده   → intent=findings  items=4
چند یافته باز دارم؟         → intent=summary
تری‌اژ یافته‌ها              → intent=triage
asdfgh                      → intent=unknown
```

---

# فاز ۷ به بعد — تکمیل فیچرها و آنالایزرهای جدید

از اینجا به بعد این فایل به‌روزرسانی نمی‌شود؛ مرجع اصلی **README.md** است. خلاصه‌ی تغییرات:

| دور | موضوع |
|---|---|
| تکمیل | لغو واقعی اسکن، rate-limit، پروفایل‌ها، کرال، Recon، API key، AuthConfig با رمزگذاری، گزارش HTML/JSON/CSV/SARIF، اثر انگشت و diff، Alembic، CLI، i18n داشبورد |
| آنالایزرها | JWT، CSRF، Command Injection، Path Traversal، Host Header، SSRF (callback/متادیتا)، XXE، CRLF، IDOR، File Upload (+اثبات RCE)، SSTI، LFI، Deserialization، Prototype Pollution، GraphQL، Session/Logout/Enumeration/Rate-limit، رمزهای پیش‌فرض، Mass Assignment، HPP، Forced Browsing، منطق/Cache، Request/h2c Smuggling، نشانه‌های DoS |
| اصل | تست‌های تهاجمی «اثبات بدون خراب‌کاری» هستند؛ DoS واقعی و C2 خودکار عمداً وجود ندارند (توضیح در README). |
