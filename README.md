# ShadowScanner

اسکنر امنیت **محلی و قاعده‌ای** برای وب و سورس‌کد — بدون هیچ API ابری، مدل زبانی یا هزینه‌ای.
 FastAPI + PostgreSQL + داشبورد Vanilla JS (RTL/فارسی).

> Local, rule-based web & source security scanner. No cloud API, no LLM, no cost.
> FastAPI backend, PostgreSQL storage, dependency-free Persian dashboard.

## قابلیت‌ها

| حوزه | چه چیزی |
|---|---|
| اسکن وب | ۱۳ آنالایزر پسیو (هدرها، TLS، CORS، کوکی، افشای فایل، متدها، کشف محتوا، کرال، Recon، JWT/CSRF، DOM XSS، postMessage) + ۲۴ تست فعال فقط با پروفایل `lab-active`: SQLi (خطا/Boolean/time-based/UNION/stacked/out-of-band + سطح‌های JSON/هدر/کوکی/مسیر/sort + دور زدن لاگین + دور زدن WAF + تشخیص دیتابیس)، NoSQL، LDAP/XPath، XSS، Open Redirect، Command Injection، Path Traversal، LFI، Host Header، CRLF، JWT alg=none، SSRF، XXE، IDOR، File Upload، SSTI، Deserialization، Prototype Pollution، GraphQL، Session Fixation، Logout، User Enumeration، Rate Limit، Mass Assignment، Method Tampering، HPP، Forced Browsing، منطق کسب‌وکار، Race Condition، Cache Poisoning |
| اسکن سورس‌کد | ۳۵ قاعده برای Python/JS/TS/PHP/Java/Go + الگوهای سکرت، با redact و dedupe |
| Safeguard | شروع اسکن بدون `authorized_by` و `confirmed=true` رد می‌شود؛ هدر `X-ShadowScan-Engagement` روی هر درخواست؛ audit trail مجوزها |
| محدوده | ScopeGuard (میزبان/پورت/پیشوند مسیر)، بررسی مجدد هر ریدایرکت، rate-limit و سقف همزمانی |
| یافته‌ها | روبریك شدت + CVSS + PoC متنی، اینباکس تریاژ، اثر انگشت (جدید/تکراری/برطرف‌شده)، گزارش HTML/JSON/CSV/SARIF |
| احراز هویت هدف | cookie / header / basic / form-login با تست لاگین |
| داشبورد | ۶ نما، فارسی/English، تم تیره/روشن، ورود با API key، جستجو و مرتب‌سازی اینباکس، خروجی CSV، میان‌برهای صفحه‌کلید، به‌روزرسانی زنده (WebSocket)، دستیار قاعده‌ای (۱۴ intent) + Ollama اختیاری |
| اسکن سورس (پیشرفته) | تحلیل AST پایتون برای جریان داده‌ی چندخطی (SQLi/Command Injection) و حالت diff نسبت به شاخه‌ی git (`config.git_base`) |
| CLI | `shadowscanner scan start …`، `report`، `diff`، `ask` |

## شروع سریع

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

### Request Smuggling (فقط با تأیید صریح)

این تست عمداً پیش‌فرضِ خاموش دارد چون می‌تواند روی زنجیره‌ی پروکسیِ واقعی اثر بگذارد. برای اجرا،
هم پروفایل `lab-active` لازم است و هم این کلید در تنظیمات اسکن:

```json
{ "config": { "profile": "lab-active", "request_smuggling": true } }
```

حداکثر ۳ پروب (CL.TE / TE.CL / TE.TE) و ۶ درخواست خام به همان میزبان/پورت هدف ارسال می‌شود.
سرور آزمایشگاهی ناامن برای تمرین: `python -c "import sys; sys.path.insert(0,'tests'); import naive_server, socket; s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; naive_server.start(p); import time; time.sleep(3600)"`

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

## مجوز

MIT — فایل [LICENSE](LICENSE).
