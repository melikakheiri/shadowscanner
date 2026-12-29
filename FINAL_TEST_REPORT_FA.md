# گزارش نهایی تست و کنترل کیفیت

> مرحله ۱۰ · همه اعداد این گزارش از اجرای واقعی تست‌ها و تماس‌های واقعی API گرفته شده‌اند.

---

## ۱. خلاصه اجرایی

| حوزه | اجرا شد؟ | نتیجه |
|---|---|---|
| تست واحد پایتون (ماژول‌های جدید) | ✅ بله | **۴۴ موفق / ۰ شکست / ۰ خطا / ۰ skip** |
| تست یکپارچگی آفلاین داشبورد (Next.js + PostgreSQL) | ✅ بله | **۱۷ بررسی موفق / ۰ شکست** |
| PostgreSQL واقعی | ✅ بله | `drizzle-kit push` → «Changes applied» |
| عملکرد با داده مصنوعی بزرگ | ✅ بله | ۱۰٬۰۰۰ رکورد (پایتون) و ۲٬۰۰۰ رکورد (داشبورد) |
| صحت خروجی CSV | ✅ بله | BOM + ۲۹ ستون + ۶ مجموعه + redaction + ضد تزریق |
| typecheck / build | ✅ بله | `next typegen` ✓ · `tsc --noEmit` ۰ خطا · `next build` ✓ |
| تست‌های موجود ریپوی پایتون | ❌ خیر | وابستگی‌ها نصب نبودند (توضیح در بخش ۷) |
| مهاجرت Alembic روی دیتابیس زنده | ❌ خیر | فقط `py_compile` (توضیح در `DATABASE_CHANGES_FA.md`) |
| WebSocket | ❌ خیر | نیاز به `websockets`/`fastapi` دارد (توضیح در بخش ۷) |

---

## ۲. تست‌های واحد پایتون

اجرا با:
```
PYTHONPATH=backend python3 backend/tests/run_evidence_quality_tests.py
```

```
کل تست‌ها: 44
موفق: 44
شکست: 0
خطا: 0
اجرا نشده (skip): 0
```

### تفکیک

| فایل | تعداد | پوشش |
|---|---|---|
| `backend/tests/test_evidence_quality.py` | ۳۳ | موتور کیفیت شواهد، تکراری‌ها، CSV، چارچوب دقت انجین |
| `backend/tests/test_assistant_evidence.py` | ۱۱ | دستیار، بازگشت قاعده‌ای، پاک‌سازی ادعای بدون مدرک، redaction |

### مهم‌ترین تست‌ها

| تست | چه چیزی را قفل می‌کند |
|---|---|
| `test_weights_sum_to_100` | مجموع وزن معیارها دقیقاً ۱۰۰ است |
| `test_independent_from_severity_confidence_and_count` | ۳۶ ترکیب شدت×اطمینان×تعداد شاهد هیچ‌کدام وضعیت را تغییر نمی‌دهند |
| `test_score_is_deterministic_and_bounded` | امتیاز تصادفی نیست و در بازه ۰–۱۰۰ است |
| `test_contradictory_is_exploited_without_proof` | ادعای اکسپلویت بدون شاهد اجرایی → `CONTRADICTORY` |
| `test_template_only` | شاهد قالبی PoC → `TEMPLATE_ONLY` و منبع `template` |
| `test_duplicate_evidence` | سه شاهد یکسان → `DUPLICATE` با `duplicate_count=2` |
| `test_idempotency_guard` | ارزیابی به‌روز، دوباره نوشته نمی‌شود |
| `test_exact_duplicates_detected_and_nothing_deleted` | تکراری‌ها شناسایی شدند و `preserved_ids` کامل است |
| `test_independent_findings_not_grouped` | دو یافته مستقل اشتباهاً هم‌گروه نمی‌شوند |
| `test_formula_injection_blocked` | `=CMD('calc')` به `'=CMD('calc')` تبدیل شد |
| `test_secrets_redacted` | `api_key= ABCD…` به `[REDACTED]` تبدیل شد |
| `test_six_datasets` | هر شش خروجی CSV با BOM و تعداد ردیف درست |
| `test_unverified_without_labels` | بدون برچسب مرجع → `UNVERIFIED` و `precision=None` |
| `test_offline_run_has_no_fabricated_scores` | هیچ امتیاز ساختگی برای انجین‌های `UNVERIFIED` تولید نشد |
| `test_predictor_error_does_not_abort_run` | خطای یک انجین کل ارزیابی را متوقف نکرد |
| `test_unsupported_verdict_is_removed` | ادعای «this finding is confirmed» از پاسخ مدل حذف شد |
| `test_ollama_failure_falls_back_without_crash` | پاسخ ۵۰۳ از Ollama → بازگشت قاعده‌ای بدون شکست |
| `test_connection_exception_falls_back` | `ConnectionError` → بازگشت قاعده‌ای |
| `test_duplicate_explanation_mentions_no_deletion` | توضیح تکراری‌ها صراحتاً می‌گوید رکوردی حذف نشده |

---

## ۳. تست یکپارچگی آفلاین داشبورد (PostgreSQL واقعی)

همه با `curl` روی سرور production اجرا شدند.

| # | بررسی | نتیجه |
|---|---|---|
| ۱ | `GET /api/health` | `{"ok":true,…,"database":"configured"}` |
| ۲ | `npx drizzle-kit push` | `[✓] Changes applied` |
| ۳ | `POST /api/seed {count:2000}` | `{"seeded":true,"inserted":2000}` |
| ۴ | `POST /api/assess` | `total=2000 · updated=2000 · failed=0` |
| ۵ | `POST /api/assess` مجدد (idempotent) | `updated=0 · skipped_up_to_date=2000` |
| ۶ | `POST /api/assess {force:true}` | تاریخچه رشد نکرد (`2120` ثابت) → ثبت چندباره رخ نداد |
| ۷ | `GET /api/stats` | `total=2000, assessed=2000, requiresReview=1075, avgScore=74.98, duplicates=2323` |
| ۸ | فیلتر `quality=` برای هر ۷ وضعیت | `COMPLETE 489 · INCOMPLETE 436 · MISSING 179 · DUPLICATE 221 · CONTRADICTORY 179 · TEMPLATE_ONLY 360 · REQUIRES_REVIEW 136` (جمع = ۲۰۰۰) |
| ۹ | فیلتر `validation=` | `validated 356 · rejected 275 · uncertain 1369` |
| ۱۰ | فیلتر `requiresReview=true` | `1075` |
| ۱۱ | `POST /api/triage` (تصمیم انسانی) | `{"ok":true,"version":2}` |
| ۱۲ | **حفظ تصمیم انسانی پس از ارزیابی مجدد با `force`** | `validation=validated, status=resolved, note="تست بازبینی انسانی"` بدون تغییر |
| ۱۳ | `GET /api/findings/{id}` | `assessment` + `stored` + `history(1)` + `criteria(8)` + `contradictions` |
| ۱۴ | `GET /api/export/index` | ۲۹ ستون · ۶ مجموعه |
| ۱۵ | `GET /api/export/csv?dataset=all` | ۲۰۰۰ ردیف · ۳٬۰۴۵٬۲۰۰ بایت · BOM = `EF BB BF` |
| ۱۶ | شش مجموعه CSV | `all 2000 · complete 489 · requires_review 1075 · incomplete 1420 · validated 356 · rejected 275` |
| ۱۷ | `GET /api/engine-quality` | ۴۲ انجین · ۲ `VERIFIED` · ۴۰ `UNVERIFIED` · ۸۰ مورد |
| ۱۸ | `GET /api/duplicates` | `exact 16 · similar 115 · شاهد یکتا 2134 از 3935 · deletedRecordCount=0` |
| ۱۹ | `POST /api/assistant` | پاسخ فارسی قاعده‌ای (Ollama تنظیم نشده) + نام موتور |
| ۲۰ | `GET /` (داشبورد) | `HTTP 200` · ۲۶٬۴۰۷ بایت |
| ۲۱ | `GET /reports` | `HTTP 200` |

---

## ۴. آزمون عملکرد

### ۴.۱ پایتون — ۱۰٬۰۰۰ رکورد مصنوعی

| عملیات | زمان |
|---|---|
| `analyze_duplicates` (۱۰٬۰۰۰ یافته) | ۰٫۲۳ ثانیه |
| `assess_finding` × ۱۰٬۰۰۰ | ۰٫۶۵ ثانیه |
| `summarize` | ۰٫۰۰۳ ثانیه |
| `render_csv_v2` (۱۰٬۰۰۰ ردیف) | ۳٫۵۸ ثانیه |
| حجم CSV تولیدشده | ۱۱٬۱۲۵٬۱۳۵ بایت |

نتیجه آماری روی همان ۱۰٬۰۰۰ رکورد:
`COMPLETE 6853 · INCOMPLETE 1718 · MISSING 1429` · میانگین امتیاز `81.09`.

### ۴.۲ داشبورد — ۲٬۰۰۰ رکورد در PostgreSQL

| اندپوینت | زمان |
|---|---|
| `GET /api/stats` | ۳۱ ms |
| `POST /api/assess` (idempotent) | ۱٬۰۲۲ ms |
| `POST /api/assess` (force) | ۹۲۱ ms |
| `GET /api/findings?limit=2000` | ۱۰۹ ms |
| `GET /api/export/csv?dataset=all` | ۱٬۰۸۸ ms |
| `GET /api/duplicates` | ۶۹۹ ms |
| `GET /api/engine-quality` | ۲۸ ms |
| `POST /api/assistant` | ۱۴ ms |
| `GET /` | ۱۶ ms |

---

## ۵. بررسی‌های کیفی کد

| بررسی | نتیجه |
|---|---|
| `npx next typegen` | ✓ Types generated successfully |
| `npm exec tsc -- --noEmit --pretty false` | ۰ خطا |
| `npm run build` | ✓ موفق، ۱۶ مسیر (۱۴ API + `/` + `/reports`) |
| `python3 -m py_compile` روی همه فایل‌های پایتون جدید | ✓ COMPILE OK |
| بررسی نشت اتصال | همه مسیرهای DB داخل `db.transaction()` یا `_session_scope()` با `finally` |
| بررسی نشت حافظه در کلاینت | همه `useEffect`ها با `alive=false` در cleanup |

---

## ۶. سازگاری با نسخه قبلی

- `backend/core/reports.py:render_csv()` **دست‌نخورده** باقی ماند؛ خروجی جدید در
  `backend/core/csv_export.py:render_csv_v2()` اضافه شد.
- `backend/core/assistant.py` و `backend/core/llm.py` دست‌نخورده‌اند؛ ماژول جدید
  `backend/core/assistant_evidence.py` روی همان `ask_ollama` و `redact_secrets` سوار است.
- داشبورد قدیمی `backend/static/dashboard/` بدون تغییر باقی ماند و فونت
  `vazirmatn-arabic-wght-normal.woff2` آن برای داشبورد جدید کپی (نه منتقل) شد.
- تم مشکی/سبز نئونی، راست‌چینی، فارسی بودن و انیمیشن سه‌بعدی در داشبورد جدید حفظ شد
  (مکعب سه‌بعدی چرخان + حلقه‌ها + خط اسکن + درخشش نئونی).
- مهاجرت `0004` فقط ستون و ایندکس و جدول **جدید** اضافه می‌کند؛ هیچ تغییر مخربی ندارد.

---

## ۷. چه چیزی واقعاً تست نشد (صداقت گزارش)

| مورد | علت |
|---|---|
| ۳۶ فایل تست موجود در `backend/tests/` | بسته‌های `pytest`، `fastapi`، `sqlalchemy`، `asyncpg`، `httpx`، `pydantic` و `websockets` در sandbox نصب نبودند. **هیچ تست موجودی حذف، ضعیف یا دور زده نشد.** |
| عملکرد WebSocket روی داده آزمایشی | نیاز به `websockets`/`fastapi` دارد؛ روتر `ws.py` دست‌نخورده باقی ماند. |
| اجرای مهاجرت Alembic روی دیتابیس زنده | نیاز به `alembic`/`sqlalchemy` دارد؛ صحت syntactic با `py_compile` تأیید شد و معادل Drizzle روی PostgreSQL واقعی اجرا شد. |
| دقت ۴۰ انجین شبکه‌محور | نیاز به داده مرجع برچسب‌خورده از اسکن واقعی دارد؛ ارسال درخواست به هدف خارجی ممنوع است → `UNVERIFIED`. |
| Ollama واقعی | سرویس Ollama در sandbox در دسترس نبود؛ مسیر با کلاینت ساختگی در تست واحد و مسیر بازگشت قاعده‌ای در تست یکپارچگی بررسی شد. |
