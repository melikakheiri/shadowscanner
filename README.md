# ShadowScanner

اسکنر امنیت **محلی و قاعده‌ای** برای وب و سورس‌کد — بدون هیچ API ابری، مدل زبانی یا هزینه‌ای.
 FastAPI + PostgreSQL + داشبورد Vanilla JS (RTL/فارسی).

> Local, rule-based web & source security scanner. No cloud API, no LLM, no cost.
> FastAPI backend, PostgreSQL storage, dependency-free Persian dashboard.

## قابلیت‌ها

| حوزه | چه چیزی |
|---|---|
| اسکن وب | ۱۳ آنالایزر پسیو (هدرها، TLS، CORS، کوکی، افشای فایل، متدها، کشف محتوا، کرال، Recon، JWT/CSRF، DOM XSS، postMessage) + ۳۲ تست فعال فقط با پروفایل `lab-active`: SQLi (خطا/Boolean/time-based/UNION/stacked/out-of-band/نشت نسخه + سطح‌های JSON/هدر/کوکی/مسیر/sort + دور زدن لاگین/WAF + تشخیص دیتابیس)، NoSQL، LDAP/XPath، XSS (بازتابی/DOM/Stored)، Open Redirect، Command Injection، Path Traversal، LFI، Host Header، CRLF، JWT، SSRF (callback + متادیتای ابر + سرویس داخلی)، XXE، IDOR، File Upload، SSTI، Deserialization، Prototype Pollution، GraphQL، Session Fixation، Logout، User Enumeration، Rate Limit، رمزهای پیش‌فرض، Mass Assignment، Method Tampering، HPP، Forced Browsing، منطق کسب‌وکار، Race Condition، Cache Poisoning، Request/h2c Smuggling، نشانه‌های DoS |
| اسکن سورس‌کد | ۳۵ قاعده برای Python/JS/TS/PHP/Java/Go + الگوهای سکرت، با redact و dedupe |
| Safeguard | شروع اسکن بدون `authorized_by` و `confirmed=true` رد می‌شود؛ هدر `X-ShadowScan-Engagement` روی هر درخواست؛ audit trail مجوزها |
| محدوده | ScopeGuard (میزبان/پورت/پیشوند مسیر)، بررسی مجدد هر ریدایرکت، rate-limit و سقف همزمانی |
| یافته‌ها | روبریك شدت + CVSS + PoC متنی، اینباکس تریاژ، اثر انگشت (جدید/تکراری/برطرف‌شده)، گزارش HTML/JSON/CSV/SARIF |
| احراز هویت هدف | cookie / header / basic / form-login با تست لاگین |
| داشبورد | ۶ نما، فارسی/English، تم تیره/روشن، ورود با API key، جستجو و مرتب‌سازی اینباکس، خروجی CSV، میان‌برهای صفحه‌کلید، به‌روزرسانی زنده (WebSocket)، دستیار قاعده‌ای (۱۴ intent) + Ollama اختیاری |
| اسکن سورس (پیشرفته) | تحلیل AST پایتون برای جریان داده‌ی چندخطی (SQLi/Command Injection) و حالت diff نسبت به شاخه‌ی git (`config.git_base`) |
| CLI | `shadowscanner scan start …`، `report`، `diff`، `ask` |

## نسخهٔ ۱٫۱٫۱ (ShadowScan v1.1.1) — Security Remediation & Hardening

مستند کامل یافته‌ها، جزئیات پیاده‌سازی، نتایج تست‌ها و محدودیت‌های باقی‌مانده در فایل `SHADOWSCAN_V1_1_1_REMEDIATION_REPORT.md` آمده است. این نسخه یک remediation هدفمند روی ۱.۱.۰ است و معماری و Safeguardهای موجود را حفظ می‌کند.

### الزامات Production (`APP_ENV=production`)
- **کلید رمزنگاری:** `crypto.py` کلید را از `Settings` اعتبارسنجی‌شده می‌گیرد (نه `os.environ` مستقیم)، پس `SECRET_KEY` داخل `.env` درست استفاده می‌شود. `SECRET_KEY` باید صریح، حداقل ۳۲ کاراکتر و غیر-placeholder باشد. در production فایل `.secret_key` خوانده یا ساخته نمی‌شود و هیچ کلید خودکاری تولید نمی‌شود. `FERNET_KEY` (اختیاری) فقط اگر غیرخالی باشد باید یک کلید ۳۲ بایتی معتبر Fernet باشد و در صورت ست بودن استفاده می‌شود؛ برای سازگاری داده‌های قبلی فرمول مشتق `SECRET_KEY` (sha256 → urlsafe_b64) تغییر نکرده است (نیازی به migration نیست). در توسعه/تست فایل `.secret_key` محلی با `xb` و `0600` به صورت سندیکس‌شده فقط برای راحتی توسعه مجاز است.
- **دیتابیس:** `DATABASE_URL` باید صریح (`model_fields_set` از env یا `.env`) و PostgreSQL با رمز غیرخالی و غیرپیش‌فرض (`shadowscan123`/`CHANGE_ME` ممنوع) باشد. در production **هیچ جایگزینی پنهانی (fallback) به پورت دیگر و هیچ دیتابیس جاسازی‌شده (`pgserver`) اجرا یا نصب نمی‌شود** (حتی با `PGSERVER_AUTOSTART=1`). در توسعه و تست fallbackهای محلی همچنان کار می‌کنند.
- **CORS و API_KEY:** مثل قبل `API_KEY` صریح لازم است و `CORS_ORIGINS` شامل `*` و رگکس پورت‌های لوکال در production ممنوع است.

### شدت SSTI و سیاست شبکه (DNS/IP)
- **SSTI:** کلید تکراری `ssti` حذف شد و یک مرجع واحد **`CRITICAL` / `cvss_score = 9.8` / `CWE-1336`** است (شامل نگاشت `CWE_SEVERITY` و خروجی همه گزارش‌ها و داشبورد). سایر شدت‌ها تغییر نکرده‌اند.
- **NetworkAccessPolicy و جلوگیری از DNS Rebinding/TOCTOU:** سیاست پیش‌فرض سخت‌گیرانه (`NetworkAccessPolicy`) loopback، private، link-local (`169.254.169.254`)، unspecified، multicast و reserved/non-global را رد می‌کند و IPv4-mapped IPv6 (`::ffff:127.0.0.1`) و فرم‌های عددی جایگزین IPv4 (`2130706433`، `0x7f000001` و...) را استاندارد می‌کند. برای **نام دامنه‌ها** در `ScopeGuard` اتصال به loopback یا private به صورت پیش‌فرض ممنوع است. در `ScopedHTTPClient` ماژول شبکه یک بار DNS را resolve و اعتبارسنجی کرده و سوکت TCP را به **همان IP عددی اعتبارسنجی‌شده** وصل می‌کند (بدون resolve مجدد توسط httpx)، با حفظ هدر `Host` و SNI دامنه اصلی. پاسخ DNS چند IP‌ای که حتی یک IP ممنوعه داشته باشد کاملاً رد می‌شود (Fail-Closed). هر ریدایرکت با `ScopeGuard` و سیاست سوکت سنجیده می‌شود و سوکت‌های خام (`RawConnection` در اسکنرهای Smuggling/Slowloris/h2c و `tls_handshake` آنالایزر TLS) هم از همان سیاست و همان IP اعتبارسنجی‌شده استفاده می‌کنند. `scope_config` در API نمی‌تواند سیاست شبکه را تغییر دهد.
- **استثنای سیاست برای لب محلی:** اگر خود `ScopeGuard` صریحاً روی یک **IP عددی loopback** (مثل `http://127.0.0.1:18080`) تنظیم شده باشد، سیاست پیش‌فرض فقط loopback را برای همان Scope هدف (میزبان/پورت/مسیر مجاز) باز می‌گذارد تا لب محلی پروژه کار کند (سیاست `NetworkAccessPolicy` خام به صورت پیش‌فرض loopback را هم رد می‌کند و می‌تواند در کد صریحاً ست شود).

### تغییرات مهم برای استقرار (Deployment Notes)
۱) استقرار production باید `APP_ENV=production`، `DATABASE_URL` صریح با رمز قوی غیرپیش‌فرض، `SECRET_KEY` حداقل ۳۲ کاراکتری (یا در صورت استفاده اختیاری از `FERNET_KEY` کلید معتبر — ولی `SECRET_KEY` همچنان الزامی در `Settings` است) و `API_KEY` صریح داشته باشد. ۲) اگر داده‌هایی قبلاً با فایل تصادفی `.secret_key` رمز شده باشد در حالی که در `.env` هم `SECRET_KEY` متفاوتی قرار داشته، در ۱.۱.۰ `crypto` از فایل استفاده می‌کرد؛ در ۱.۱.۱ فقط `SECRET_KEY` ملاک است — پس `SECRET_KEY` باید همان کلیدی باشد که داده‌ها با آن رمز شده‌اند (کلید فایل را بازنویسی نکنید). ۳) نام دامنه‌ای که در شبکه محلی شما به IP خصوصی اشاره دارد را با IP عددی مجاز Scope تعریف کنید. CI اکنون در صورت هر خطای `ruff check backend` متوقف و شکست می‌خورد.

## نسخهٔ ۱٫۱ — قابلیت اطمینان و سخت‌سازی امنیتی

### وضعیت اسکن (completed / partial / failed)

| وضعیت | معنی |
|---|---|
| `completed` | همهٔ فایل‌ها/آنالایزرها کامل بررسی شدند؛ «یافته‌ای نیست» یعنی همین اسکن کامل سالم بوده است. |
| `partial` | اسکن انجام شد ولی پوشش ناقص است (خطای فایل/زمان‌تمام‌شده/سقف منابع/آنالایزر ناموفق). **هرگز نباید آن را نتیجهٔ پاکِ کامل دانست.** |
| `failed` | اسکن انجام نشد (خطای بحرانی، احراز هویت، نقض محدوده، یا موفقیت هیچ فایلی/آنالایزری). |

در اسکن سورس، شکست هر فایل (timeout، خطای parse، دیکود، خطای قاعده) ثبت می‌شود و بقیهٔ فایل‌ها ادامه پیدا می‌کنند؛ خلاصهٔ اسکن و گزارش (JSON/HTML) شامل `status`، تعداد فایل‌های کشف‌شده/اسکن‌شده/ناموفق/ردشده، خطاهای timeout/parse/decode، خطوط بلند چانک‌شده، تعداد یافته و مدت اسکن است.

### محدودیت منابع (قابل تنظیم با متغیر محیطی)

| متغیر | پیش‌فرض | سقف سخت |
|---|---|---|
| `MAX_FILE_SIZE` | 512KB (`524288`) | 64MB |
| `PER_FILE_TIMEOUT` | 10 ثانیه | 600 ثانیه |
| `MAX_SCAN_DURATION` | 1800 ثانیه | 86400 ثانیه |
| `MAX_CONCURRENT_FILES` | 1 (ترتیبی) | 32 |

خطوط بلند (minified) دیگر کل فایل را رد نمی‌کنند؛ به پنجره‌های هم‌پوشان تقسیم و اسکن می‌شوند تا هم پوشش حفظ شود و هم کار هر regex محدود بماند. تایم‌اوت هر فایل بین قواعد بررسی می‌شود (همکارانه) و فایل‌های ردشده به‌خاطر سقف اندازه، اسکن را `partial` می‌کنند.

### حالت اجرا و الزامات Production (`APP_ENV`)

`APP_ENV` یکی از `development` (پیش‌فرض)، `testing` یا `production` است. در **production** استارت‌آپ با پیکربندی ناامن fail-fast می‌شود:

- `API_KEY` خالی نباشد — تولید: از پوشهٔ `backend` دستور `python -m core.api_auth`
- `SECRET_KEY` صریح تنظیم شده باشد (در production کلید فایلی خودکار ساخته نمی‌شود) — تولید: `python -m core.crypto`
- رمز پیش‌فرض دیتابیس (`shadowscan123`) استفاده نشود
- `CORS_ORIGINS` شامل `*` نباشد و رگکس «هر پورت لوکال» هم در production غیرفعال است (فقط originهای صریح)

حالت توسعهٔ محلی مثل قبل بدون کلید و با دکمهٔ 🔑 داشبورد کار می‌کند. کلیدهای قبلی `.secret_key` و داده‌های رمز‌شدهٔ موجود بدون تغییر باقی می‌مانند؛ اگر `SECRET_KEY` عوض شود، رمزگشایی با خطای صریح `CryptoError` متوقف می‌شود (نه سکوت).

### تست‌ها

```bash
cd backend
python -m unittest discover -s tests -p "test_*.py"   # همهٔ تست‌های آفلاین + v1.1
python tests/test_v11_reliability.py                   # قابلیت اطمینان/امنیت (۲۱ تست)
python tests/test_v11_integration.py                   # آنالایزرها روی لب ASGI واقعی (۱۰ تست)
```

تست‌های یکپارچه روی اپ‌های آزمایشگاهی محلیِ داخل همین ریپو اجرا می‌شوند (آسیب‌پذیر و امن) و یافتهٔ واقعی را assert می‌کنند؛ هیچ تستی به هدف خارجی دست نمی‌زند. تست سرتاسری با PostgreSQL واقعی: `pip install pgserver` و سپس `python tests/e2e_smoke.py`.

### محدودیت‌های شناخته‌شده

- تایم‌اوت هر فایل «همکارانه» است (بین اجرای قواعد و بین فایل‌ها بررسی می‌شود)؛ یک regex تکی روی پنجرهٔ محدود خط اجرا می‌شود و عملاً کران‌دار است، ولی قطع اجباری وسط یک فراخوانی regex انجام نمی‌شود.
- همزمانی فایل‌ها با ThreadPool است و زیر سقف GIL پایتون است؛ برای اسکن‌های بزرگ CPU-bound سرعت خطی نمی‌دهد، ولی ایزولاسیون و دترمینیسم خروجی حفظ می‌شود.
- آنالایزرهای callbackمحور (SSRF/XXE/cmd_blind) نیاز دارند تارگت بتواند به listener اسکنر برسد؛ در محیط‌های ایزوله ممکن است فقط حالت blind با اطمینان کمتر ثبت شود.


## شروع سریع (روش محلی روی پورت ۳۰۰۰ — تک‌فرمان، بدون نیاز به دیتابیس دستی)

اگر می‌خواهید داشبورد و API روی پورت **۳۰۰۰** با هم بالا بیایند و `Add target` بدون خطای `File not found` کار کند:

```bash
python run_local.py
# یا با دابل‌کلیک روی start-port3000.bat (در ویندوز)
```

سپس در مرورگر باز کنید: **http://127.0.0.1:3000/dashboard/** (مسیر `http://127.0.0.1:3000/backend/static/dashboard/` هم کار می‌کند).

- دیتابیس: اگر Postgres محلی (پورت ۵۴۳۲) یا Postgres داکر (پورت ۵۴۳۴) روشن باشد از آن استفاده می‌کند؛ در غیر این صورت **خودکار PostgreSQL جاسازی‌شده (`pgserver`) را در `~/.shadowscanner-pgdata` راه‌اندازی می‌کند** (پایتون ۳.۱۱ تا ۳.۱۲).
- هدف آزمایشگاهی داخلی روی `http://127.0.0.1:18080` هم خودکار اجرا می‌شود و یک تارگت `lab-local` برای تست اولیه ثبت می‌شود.
- اگر می‌خواهید Live Server روی پورت ۳۰۰۰ روشن بماند، دستور `python run_local.py --port 8010 --no-browser` را اجرا کنید؛ داشبورد به صورت خودکار بک‌اند را پیدا می‌کند.

### حالت داکر / اجرای دستی کلاسیک



```bash
# ۱) تنظیمات
cp .env.example .env            # رمز دیتابیس را عوض کنید
make setup                      # گواهی TLS هدف آزمایشگاهی (اختیاری)

# ۲) اجرا
docker compose up -d postgres backend test-target tls-target
# یا بدون Docker:
cd backend && pip install -r requirements.txt && uvicorn main:app --reload

# ۳) استفاده
open http://127.0.0.1:8000/dashboard/     # داشبورد
open http://127.0.0.1:8000/docs           # Swagger
curl http://127.0.0.1:8000/api/health
```

### CLI

```bash
pip install .                       # یا: pip install -e .
shadowscanner serve
shadowscanner targets add --name lab --url http://127.0.0.1:18080
shadowscanner scan start TARGET_ID --profile lab-active --authorized-by tester --type full --watch
shadowscanner report SCAN_ID --format sarif --out report.sarif.json
shadowscanner diff SCAN_ID
```

### API key و کلید رمزگذاری

در `.env` مقدار `API_KEY` را تنظیم کنید؛ از آن پس همه درخواست‌ها باید هدر
`X-API-Key: …` (یا `Authorization: Bearer …`) داشته باشند. خالی بودن یعنی حالت توسعه محلی.

رمزهای AuthConfig با Fernet در دیتابیس رمز می‌شوند. کلید از `SECRET_KEY` ساخته می‌شود؛
اگر تنظیم نشود، یک فایل `backend/.secret_key` (gitignore شده) ساخته می‌شود. در استقرار
حتماً `SECRET_KEY` را تنظیم کنید.

### Migration دیتابیس

جداول با Alembic ساخته/به‌روز می‌شوند و در startup خودکار `upgrade head` اجرا می‌شود
(دیتابیس‌های قدیمیِ create_all فقط stamp می‌شوند). برای migration جدید:

```bash
cd backend && alembic revision --autogenerate -m "..." && alembic upgrade head
```

### تست سرتسرّی (با PostgreSQL واقعی)

```bash
pip install pgserver            # PostgreSQL جاسازی‌شده، بدون نصب سیستم
cd backend && python tests/e2e_smoke.py
# یا با دیتابیس خودتان:
DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/db python tests/e2e_smoke.py
```

### تست‌های تهاجمی (پروفایل lab-active)

**اصل «اثبات بدون خراب‌کاری»** — نسخه‌های خطرناک این تست‌ها عمداً به شکل اثبات‌گر پیاده شده‌اند:

| به‌جای | نسخه‌ی اثبات‌گر |
|---|---|
| Webshell واقعی | فایل PHP/JSP/ASP که **فقط** یک نشانگر چاپ می‌کند (بدون هیچ ورودی/فرمان) و خودش را حذف می‌کند؛ اگر نشانگر در پاسخ آمد → RCE اثبات شد |
| Reverse shell | payload فقط یک درخواست HTTP به listener اسکنر می‌فرستد (curl/wget/nslookup/certutil)؛ دریافت callback = اجرای فرمان، بدون هیچ شل |
| Dump جدول کاربران | پیش‌فرض: فقط **نام جدول‌ها** و **تعداد سطر**. با `"sqli_dump": {"rows": 20}` در تنظیمات اسکن، سطرهای واقعی جدول اول خوانده می‌شود (حداکثر ۲۰۰ سطر) و ستون‌های حساس (رمز/کارت/توکن) خودکار `[REDACTED]` می‌شوند؛ با `"redact": false` خام می‌گردد. این یافته با برچسب «داده‌ی حساس» ثبت می‌شود. |
| Reverse shell / وب‌شل | داخل اسکنر ساخته نمی‌شود؛ در PoC هر یافته‌ی Command Injection/RCE، دستور آماده‌ی اجرای دستی (با LHOST/LPORT) برای جلسه‌ی مجاز آمده است |
| DoS واقعی (Slowloris/بمب ZIP) | با **۲** اتصال ناقص و یک درخواست عادی، فقط بررسی می‌شود سرور read-timeout دارد یا نه؛ هیچ فشاری وارد نمی‌شود |


همه‌ی تست‌های فعال — شامل Request Smuggling (CL.TE/TE.CL/TE.TE)، h2c Smuggling، SSRF به متادیتای ابر و سرویس‌های داخلی،
رمزهای پیش‌فرض (فرم و Basic Auth)، Race Condition (۱۰ درخواست هم‌زمان)، Stored XSS و نشانه‌های DoS — فقط با پروفایل `lab-active`
و پس از تأیید مجوز (`authorized_by` + `confirmed`) اجرا می‌شوند. برای خاموش‌کردن یک مورد: `"request_smuggling": false` در تنظیمات اسکن.

سرور آزمایشگاهی عمداً ناامن (TE نادیده گرفته می‌شود، h2c را می‌پذیرد) برای تمرین Smuggling: `tests/naive_server.py`.

### diff اسکن سورس نسبت به شاخه‌ی git

```json
{ "path": "/abs/path/to/project", "authorized_by": "tester", "confirmed": true,
  "config": { "git_base": "main" } }
```

فقط یافته‌های فایل‌های تغییرکرده نسبت به `main` گزارش می‌شوند (مناسب PR).

## تست‌ها

همه تست‌ها آفلاین‌اند (بدون شبکه، دیتابیس یا API):

```bash
cd backend
python tests/test_engine.py          # ۵۳
python tests/test_source_scan.py     # ۵۸
python tests/test_dashboard.py       # ۳۶
python tests/test_assistant.py       # ۹۹
python tests/test_completion.py      # تست‌های تکمیل فیچرها
python tests/test_completion2.py     # AST، رمزگذاری، git diff، i18n
python tests/test_analyzers.py       # JWT، CSRF، Command Injection، Path Traversal، Host Header
python tests/test_analyzers2.py      # SSRF، XXE، CRLF، IDOR، File Upload، SQLi time-based، DOM XSS
python tests/test_analyzers3.py      # UNION/stacked، سطح‌های تزریق، NoSQL/OOB/WAF، نشست، کنترل دسترسی، SSTI/LFI، منطق
python tests/test_smuggling.py       # Request Smuggling (با سرور آزمایشگاهی ناامن)
python tests/test_analyzers5.py      # SSRF داخلی/متادیتا، رمزهای پیش‌فرض، نشت نسخه‌ی دیتابیس، نشانه‌های DoS، h2c، Stored XSS
python tests/test_analyzers6.py      # اثبات RCE با فایل echo، Command Injection با callback، نام جدول‌ها، نشانه‌ی Slowloris
python tests/e2e_smoke.py            # سرتسرّی با PostgreSQL واقعی (نیازمند pgserver یا DATABASE_URL)
# یا همه با هم:
python -m unittest discover -s tests -p "test_*.py"
```

## ساختار

```
backend/
  analyzers/   تحلیل‌گرهای وب (BaseAnalyzer + ۱۲ آنالایزر)
  core/        ScopeGuard، ScopedHTTPClient، orchestrator، روبریك، PoC، fingerprint، گزارش، auth، API key
  api/routes/  targets, scans, findings, triage, source-scans, auth-configs, reports, fingerprints, engagements, assistant, ws
  models/      SQLAlchemy (targets, scans, findings, evidence, reports, finding_triage, finding_fingerprints, engagements)
  static/dashboard/  داشبورد استاتیک (بدون build)
  tests/       تست‌های آفلاین
  cli.py       خط فرمان
```

## سخت‌سازی امنیتی (خود اسکنر)

- **API key**: `API_KEY` را تنظیم کنید؛ همه‌ی `/api/*`، `/docs` و `/openapi.json` و WebSocket `/ws/scans` کلید می‌خواهند (WebSocket: `?api_key=` یا کوکی `shadowscan_api_key`). مسیرها قبل از بررسی نرمال می‌شوند (`/dashboard/../api/x` دور زدنی نیست).
- **رمز دیتابیس**: پیش‌فرض `shadowscan123` را عوض کنید؛ در startup و `/api/health` هشدار `security_warnings` می‌بینید (بدون افشای مقدارها).
- **رمز گواهی‌های هدف**: با کلید مشتق‌شده از `SECRET_KEY` (یا `FERNET_KEY` خام اختیاری) رمز می‌شوند؛ فایل `.secret_key` فقط در حالت توسعه و نبود کلید پیکربندی استفاده می‌شود و در production اصلاً استفاده نمی‌شود.
- **CORS**: فقط origen داشبورد؛ `*` هشدار می‌گیرد.
- **سقفهای سخت**: `rate_limit ≤ 200/ثانیه`، `max_workers ≤ 50`، عمق کرال ≤ ۱۰، URL ≤ ۲۰۰، timeout بین ۱ و ۱۲۰ ثانیه — هیچ تنظیم اسکن نمی‌تواند اسکنر را به ابزار فشار تبدیل کند.
- **تزریق آرگومان git**: `git_base` فقط ref معتبر می‌پذیرد.
- **تست‌های تهاجمی** فقط با پروفایل `lab-active` + تأیید مجوز اجرا می‌شوند و «اثبات بدون خراب‌کاری» هستند (جدول بالا).

## مجوز

MIT — فایل [LICENSE](LICENSE).
