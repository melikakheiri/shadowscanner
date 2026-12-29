# ممیزی کامل معماری و وضعیت شواهد — ShadowScanner

> مرحله ۱ · بازبینی کد واقعی ریپو `melikakheiri/shadowscanner` (کامیت پایه `c0cf1e1`)
> حجم کد بررسی‌شده: ۱۴۶ فایل پایتون، حدود ۲۹٬۰۴۱ خط در `backend/`

---

## ۱. نقشه معماری فعلی

| لایه | مسیر | وضعیت |
|---|---|---|
| انجین‌ها/آنالایزرها | `backend/analyzers/*.py` (۴۵ ماژول) | فعال |
| مدل‌های داده | `backend/models/schemas.py` (۲۸۳ خط) | فعال |
| مدل تریاژ | `backend/models/triage.py` (۶۴ خط) | فعال |
| کارخانه یافته | `backend/core/finding_factory.py` (۱۰۳ خط) | فعال |
| امتیازدهی ریسک | `backend/core/risk_scorer.py` (۳۷ خط) | فعال |
| روبریک شدت | `backend/core/severity_rubric.py` | فعال |
| اسکنر سورس‌کد | `backend/core/source_scanner.py`، `source_ast.py`، `source_rules.py`، `source_orchestrator.py` | فعال |
| گزارش‌گیری | `backend/core/reports.py` (۳۶۳ خط) — HTML/JSON/CSV/SARIF | فعال |
| دستیار | `backend/core/assistant.py` (۶۷۵ خط) + `backend/core/llm.py` (۹۸ خط) | فعال |
| داشبورد | `backend/static/dashboard/{index.html,app.js,styles.css,neon.js}` | فعال |
| پایگاه‌داده | PostgreSQL + SQLAlchemy async + Alembic (`0001` تا `0003`) | فعال |
| API | `backend/api/routes/*.py` (۱۲ روتر) + WebSocket در `ws.py` | فعال |

### مدل‌های Finding و Evidence

`Finding` (جدول `findings`) شامل: `id, scan_id, title, description, severity, confidence, category,
cwe_id, cvss_score, cvss_vector, impact, remediation, location, parameter, http_method,
evidence_summary, is_exploited, risk_score, created_at`.

`Evidence` (جدول `evidence`) شامل: `id, finding_id, type, title, request_data, response_data,
payload, raw_data, extra_data(JSONB), created_at`.

**مشاهده کلیدی:** در هیچ‌کدام از این دو جدول فیلدی برای «کیفیت شاهد»، «منبع شاهد»،
«تعداد تکرار»، «سازگاری» یا «نیاز به بازبینی» وجود نداشت.

---

## ۲. یافته‌های ممیزی

### ۲.۱ کدام یافته‌ها شواهد ناقص دارند؟

- **هیچ سازوکاری برای سنجش ناقص بودن وجود نداشت.** جدول `evidence` هیچ قید (constraint) یا
  بررسی‌ای ندارد که تضمین کند برای یک دسته خاص (مثلاً SQLi) هم `request_data` و هم
  `response_data` ثبت شده باشد. در نتیجه یافته‌ای با `category=sqli` می‌تواند بدون هیچ
  درخواست یا پاسخی ذخیره شود و هیچ پرچمی دریافت نکند.
- `Finding.evidence_summary` یک فیلد متنی آزاد و **اختیاری** (`Mapped[str | None]`) است؛
  خالی بودن آن هیچ اثری بر وضعیت یافته ندارد.
- `Evidence.ev_type` فقط در یک کامنت محدود شده (`'request' | 'response' | 'raw' | 'diff' | 'poc'`)
  و در سطح پایگاه‌داده هیچ CHECK constraint ندارد؛ مقدار دلخواه پذیرفته می‌شود.

### ۲.۲ کدام داده‌ها تکراری هستند؟

- در `evidence` هیچ اثرانگشت محتوایی (content fingerprint) وجود ندارد. اگر دو تحلیلگر
  مستقل (مثلاً `sqli.py` و `sqli_surfaces.py` و `sqli_extra.py` و `sqli_time.py` و
  `sqli_union.py` و `sqli_version.py` و `sqli_schema.py` — هفت ماژول SQLi) روی یک پارامتر
  یکسان نتیجه بگیرند، **هفت ردیف شاهد با محتوای یکسان** ذخیره می‌شود.
- `report_summary()` در `core/reports.py` یافته‌ها را بدون هیچ گروه‌بندی می‌شمارد؛
  بنابراین آمار «تعداد یافته‌ها» در گزارش HTML/JSON عملاً تکراری‌ها را چندبار می‌شمارد.
- در `render_csv()` هیچ حذف ردیف تکراری وجود ندارد (فقط `QUOTE_ALL`).

### ۲.۳ کجا درجات اطمینان بدون پشتوانه تعیین می‌شوند؟

این مهم‌ترین finding ممیزی است:

1. `core/finding_factory.py:make_finding()` شدت و اطمینان را از `core.severity_rubric.get_rubric()`
   می‌گیرد. این روبریک **فقط بر اساس `category` و `cwe_id`** تصمیم می‌گیرد؛ یعنی
   `confidence` پیش از آنکه هیچ شاهدی بررسی شود تعیین می‌شود.
2. `core/risk_scorer.py:calculate_risk_score()` سپس از همان `confidence` بدون پشتوانه
   برای محاسبه `risk_score` استفاده می‌کند:
   `raw = (SEVERITY_WEIGHTS[severity] × CONFIDENCE_MULTIPLIER[confidence] × 8) + (cvss × 0.3)`.
   نتیجه: یک یافته **کاملاً بدون شاهد** می‌تواند `risk_score` بالا و `confidence=certain` بگیرد.
3. در `render_html()` خط ۱۹۶ عبارت «نسخه تحلیلگر» چاپ می‌شود اما
   `api/routes/reports.py:79` صراحتاً `entry["analyzer_version"] = None` قرار می‌دهد؛
   پس در همه گزارش‌ها «ثبت نشده» نمایش داده می‌شود.
4. `Finding.confidence` یک `String(20)` بدون CHECK است؛ هیچ نگاردی وجود ندارد که
   `certain` را به وجود شاهد اجرایی مشروط کند.

### ۲.۴ کدام بخش‌ها داده شبیه‌سازی‌شده دارند؟

- `core/poc_templates.py` + `finding_factory.py:66-84`: به **هر** یافته یک شاهد از نوع
  `poc` با عنوان «PoC (اجرا نشده — فقط برای بازتولید دستی)» و `extra_data={"executed": False}`
  اضافه می‌شود، حتی وقتی `poc_payload` خالی باشد. این یک شاهد **قالبی (TEMPLATE_ONLY)** است
  که در شمارش `len(finding.evidences)` به‌عنوان شاهد واقعی حساب می‌شود.
- `backend/tests/naive_server.py` و `backend/test_target.py` و `backend/tls_target.py`:
  هدف‌های آزمایشی محلی (این بخش درست و لازم است و دست نخورد).
- در کد تولید (غیر تست) داده ساختگی دیگری پیدا نشد؛ یعنی آمارهای داشبورد واقعی‌اند،
  اما «کیفیت» آن آمارها به دلیل موارد بالا قابل اتکا نبود.

### ۲.۵ چرا یافته‌ها با وضعیت `uncertain` ذخیره می‌شوند؟

- `backend/models/triage.py:29` → `DEFAULT_VALIDATION = "uncertain"`.
- `backend/alembic/versions/0002_triage_optimistic_version.py:40` →
  `sa.Column('validation', sa.String(20), nullable=False, server_default='uncertain')`.
- هیچ ماژولی در کل ریپو `validation` را به‌صورت خودکار تغییر نمی‌دهد؛ تنها مسیر نوشتن،
  `api/routes/triage.py` (تصمیم دستی کاربر) است.

**نتیجه:** `uncertain` یک «وضعیت پیش‌فرض ساختاری» است، نه نتیجه یک تحلیل. تا پیش از این
تغییرات هیچ اطلاعاتی وجود نداشت که به بازبین بگوید **چرا** یک یافته نامشخص مانده است.
اکنون علت از طریق `assessment_reason` و `review_reasons` قابل مشاهده است.

### ۲.۶ تناقض‌های میان دیتابیس و خروجی گزارش

| # | تناقض | جزئیات |
|---|---|---|
| ۱ | ستون CSV همیشه خالی | `render_csv()` ستون `analyzer_version` را دارد ولی `api/routes/reports.py:79` آن را `None` می‌گذارد → ستون همیشه خالی و در HTML «ثبت نشده» |
| ۲ | `validation` در CSV ولی نه در دیتابیسِ یافته | ستون `validation` از جدول `finding_triage` می‌آید اما `render_csv()` مستقیماً `finding.get('validation')` را می‌خواند؛ اگر triage join نشده باشد ستون خالی می‌شود |
| ۳ | شمارش تکراری‌ها | `report_summary()` تعداد یافته‌ها را بدون گروه‌بندی می‌شمارد، در حالی که در دیتابیس چندین ردیف یک مشکل واحد هستند |
| ۴ | شاهد قالبی در شمارش | `len(evidences)` شامل PoC اجرا‌نشده می‌شود، پس «تعداد شواهد» در گزارش بزرگ‌تر از واقعیت است |
| ۵ | `is_exploited` بدون شاهد اجرایی | `Finding.is_exploited` می‌تواند `True` باشد در حالی که همه شواهد `executed: False` هستند؛ هیچ بررسی تناقضی وجود نداشت |
| ۶ | نبود redaction در CSV | `report_summary()` تابع `redact_record()` را صدا می‌زند اما `render_csv()` **مستقیماً روی داده خام** کار می‌کند → مسیر نشت سکرت به فایل CSV |
| ۷ | نبود `updated_at` | جدول `findings` فقط `created_at` دارد؛ بنابراین هیچ راهی برای فهمیدن اینکه یافته پس از آخرین ارزیابی تغییر کرده یا نه وجود نداشت |

---

## ۳. جمع‌بندی علّت‌ها

1. **نبود لایه ارزیابی شاهد**: مدل داده فقط «محتوای» شاهد را نگه می‌داشت، نه «کیفیت» آن را.
2. **تعیین اطمینان از روی دسته‌بندی، نه از روی مشاهده**: روبریک ثابت پیش از دیدن شاهد اجرا می‌شد.
3. **تزریق خودکار شاهد قالبی**: `finding_factory` به همه یافته‌ها یک PoC اجرا‌نشده اضافه می‌کند.
4. **نبود اثرانگشت تکراری‌ها**: هیچ deduplication در سطح شاهد یا یافته وجود نداشت.
5. **نبود ستون‌های ردیابی**: `analyzer_version` و `updated_at` در مدل نبودند.

همه این موارد در مراحل ۲ تا ۷ بدون حذف هیچ قابلیت قبلی برطرف شده‌اند.
