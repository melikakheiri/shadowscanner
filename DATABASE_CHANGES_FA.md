# تغییرات پایگاه‌داده

> مرحله ۶ · مهاجرت Alembic: `backend/alembic/versions/0004_evidence_quality.py`
> `revision = '0004'` · `down_revision = '0003'`
> معادل Drizzle در داشبورد: `src/db/schema.ts`

---

## ۱. ستون‌های افزوده‌شده به جدول `findings`

| ستون | نوع | Nullable | server_default | کاربرد |
|---|---|---|---|---|
| `evidence_quality` | `VARCHAR(24)` | بله | — | یکی از هفت وضعیت کیفیت شواهد |
| `evidence_quality_score` | `FLOAT` | بله | — | امتیاز ۰ تا ۱۰۰ کیفیت **مستندات** |
| `assessment_reason` | `TEXT` | بله | — | دلیل فارسی و قابل‌فهم ارزیابی |
| `evidence_source` | `VARCHAR(32)` | بله | — | منبع شواهد |
| `duplicate_count` | `INTEGER` | بله | `0` (موقت) | تعداد موارد تکراری |
| `requires_review` | `BOOLEAN` | بله | `false` (موقت) | نیاز به بازبینی انسانی |
| `assessment_timestamp` | `TIMESTAMPTZ` | بله | — | زمان آخرین ارزیابی |
| `assessment_version` | `VARCHAR(16)` | بله | — | نسخه موتور ارزیابی (`1.0.0`) |
| `missing_fields` | `JSONB` | بله | — | فهرست فیلدهای مفقود |
| `consistency_status` | `VARCHAR(24)` | بله | — | `CONSISTENT` / `SOFT_INCONSISTENT` / `INCONSISTENT` / `UNKNOWN` |
| `updated_at` | `TIMESTAMPTZ` | بله | — | برای idempotency ارزیابی |

### نکته مهم درباره `server_default`

`server_default` برای `duplicate_count` و `requires_review` **فقط در لحظه افزودن ستون**
اعمال می‌شود و بلافاصله پس از آن با `op.alter_column(..., server_default=None)` برداشته
می‌شود. دلیل:

- رکوردهای قدیمی مقدار `NULL` (یعنی «ارزیابی نشده») را حفظ می‌کنند و مقدار ساختگی
  `0` / `false` به آن‌ها تزریق نمی‌شود.
- داشبورد می‌تواند بین «ارزیابی‌شده با صفر تکرار» و «هنوز ارزیابی‌نشده» تمایز بگذارد.

## ۲. ایندکس‌های جدید

| نام | ستون‌ها | هدف |
|---|---|---|
| `ix_findings_evidence_quality` | `evidence_quality` | فیلتر داشبورد بر اساس وضعیت کیفیت |
| `ix_findings_requires_review` | `requires_review` | صف بازبینی انسانی |
| `ix_findings_assessment_timestamp` | `assessment_timestamp` | نمایش «آخرین ارزیابی» و مرتب‌سازی |

## ۳. جدول جدید `evidence_assessment_history`

برای «امکان مشاهده تاریخچه تغییرات» در داشبورد:

```
id                  BIGSERIAL PK
finding_id          UUID NOT NULL (index)
evidence_quality    VARCHAR(24)
evidence_quality_score FLOAT
assessment_reason   TEXT
evidence_source     VARCHAR(32)
duplicate_count     INTEGER
requires_review     BOOLEAN
consistency_status  VARCHAR(24)
missing_fields      JSONB
assessment_version  VARCHAR(16)
changed_fields      JSONB      -- کدام ستون‌ها در این ارزیابی تغییر کردند
assessment_timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
INDEX ix_evidence_assessment_history_finding (finding_id, assessment_timestamp)
```

عمداً **هیچ Foreign Key** به `findings.id` تعریف نشده تا حذف یک یافته، تاریخچه ارزیابی
را از بین نبرد (همان الگویی که در مهاجرت `0003` برای صف پاک‌سازی گزارش‌ها استفاده شد).

## ۴. سازگاری با داده‌های قبلی

- همه ستون‌های جدید `NULLABLE` هستند → هیچ رکورد موجودی نامعتبر نمی‌شود.
- هیچ `NOT NULL` جدیدی اضافه نشده، پس `INSERT`های قدیمی بدون تغییر کار می‌کنند.
- جدول `finding_triage` (تصمیم بازبین انسانی) **به هیچ وجه دست نخورده** است.
- هیچ `UPDATE` یا `DELETE` روی داده موجود در مهاجرت اجرا نمی‌شود.
- `backend/core/reports.py:render_csv()` دست‌نخورده باقی ماند تا تست‌های موجود
  (`backend/tests/test_reporting_offline.py`) نشکنند؛ خروجی جدید در ماژول جداگانه
  `backend/core/csv_export.py` با تابع `render_csv_v2()` اضافه شد.

## ۵. Rollback

`downgrade()` این کارها را می‌کند:

1. حذف سه ایندکس جدید (با بررسی وجود).
2. حذف یازده ستون جدید از `findings` (با بررسی وجود هر ستون).
3. جدول تاریخچه **فقط** در صورت تنظیم پرچم محیطی
   `SHADOWSCAN_ALLOW_DROP_ASSESSMENT_HISTORY=1` حذف می‌شود؛ در غیر این صورت
   داده‌های تاریخی حفظ می‌مانند (جلوگیری از از دست رفتن اطلاعات).

هر دو جهت با توابع کمکی `_column_exists` / `_table_exists` / `_index_exists`
**idempotent** هستند، پس اجرای دوباره مهاجرت خطا نمی‌دهد.

## ۶. مدیریت تراکنش و اتصال

- در بک‌اند پایتون: `backend/api/routes/evidence_quality.py:_session_scope()` یک
  `asynccontextmanager` است که در `finally` جلسه را می‌بندد؛ `commit` در مسیر موفق و
  `rollback` در مسیر خطا. هیچ اتصال باز رها نمی‌شود.
- در داشبورد: `src/server/repository.ts:runAssessment()` همه نوشتن‌ها را داخل
  `db.transaction()` انجام می‌دهد و اتصال‌ها توسط `pg.Pool` مدیریت می‌شوند.
- **جلوگیری از ثبت چندباره ارزیابی یکسان:** پیش از نوشتن، `assessment_up_to_date()`
  نسخه و زمان ارزیابی را با `updated_at` یافته مقایسه می‌کند و اگر به‌روز باشد
  نوشتن انجام نمی‌شود (`skipped_up_to_date`). حتی با `force=true`، اگر هیچ ستونی
  تغییر نکرده باشد رکورد تاریخچه جدیدی ثبت نمی‌شود.

## ۷. وضعیت اعمال‌شده

| محیط | ابزار | نتیجه |
|---|---|---|
| PostgreSQL داشبورد | `npx drizzle-kit push` | «Changes applied» — جداول و ستون‌ها ساخته شدند |
| ریپوی پایتون | Alembic `0004` | کد مهاجرت نوشته و با `py_compile` بررسی شد؛ اجرا نیاز به PostgreSQL در دسترس و نصب `alembic`/`sqlalchemy` دارد |

> **صداقت گزارش:** مهاجرت Alembic در این محیط **اجرا نشد**، چون بسته‌های
> `sqlalchemy`/`alembic`/`asyncpg` در sandbox نصب نبودند و سیاست پروژه نصب خودکار
> وابستگی‌های سنگین نبود. صحت syntactic آن با `python3 -m py_compile` تأیید شد و
> منطق آن با معادل Drizzle (که واقعاً روی PostgreSQL اجرا شد) هم‌راستا است.
