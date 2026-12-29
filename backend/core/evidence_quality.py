"""
موتور ارزیابی کیفیت شواهد یافته‌های امنیتی — ShadowScanner.

این ماژول «کاملاً آفلاین» کار می‌کند: فقط داده‌هایی را که قبلاً در پایگاه‌داده
ذخیره شده‌اند می‌خواند و هیچ درخواست جدیدی به هیچ هدفی ارسال نمی‌کند.
(قانون ۹ پروژه: توسعه قابلیت تهاجمی ممنوع.)

اصول طراحی
──────────
۱) کیفیت شاهد، شدت آسیب‌پذیری و نتیجه اعتبارسنجی سه محور «مستقل» هستند.
   این ماژول هیچ‌وقت بر اساس `severity`، `confidence`، `risk_score` یا
   «تعداد» شواهد، یک یافته را تأیید یا رد نمی‌کند.
   تنها استفاده از این فیلدها، تشخیص «تناقض» بین ادعای ثبت‌شده و شاهدِ مشاهده‌شده است
   (مثلاً `is_exploited=True` در حالی که هیچ شاهد اجرایی وجود ندارد).

۲) امتیاز کیفیت شواهد (۰ تا ۱۰۰) «احتمال واقعی بودن آسیب‌پذیری» نیست؛
   فقط نشان می‌دهد مستندات ثبت‌شده چقدر کامل، سازگار و قابل ردیابی است.

۳) هیچ امتیازی تصادفی یا ساختگی نیست: هر معیار وزن مستند دارد و هر امتیاز
   با یک دلیل فارسی قابل‌فهم همراه است.

۴) تصمیم بازبین انسانی (finding_triage) هرگز بازنویسی نمی‌شود؛
   خروجی این ماژول در ستون‌های جداگانه ذخیره می‌شود.

وضعیت‌ها: COMPLETE / INCOMPLETE / MISSING / DUPLICATE / CONTRADICTORY /
          TEMPLATE_ONLY / REQUIRES_REVIEW
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

# ──────────────────────────────────────────────
# ثابت‌های عمومی
# ──────────────────────────────────────────────
ASSESSMENT_VERSION = "1.0.0"

QUALITY_COMPLETE = "COMPLETE"
QUALITY_INCOMPLETE = "INCOMPLETE"
QUALITY_MISSING = "MISSING"
QUALITY_DUPLICATE = "DUPLICATE"
QUALITY_CONTRADICTORY = "CONTRADICTORY"
QUALITY_TEMPLATE_ONLY = "TEMPLATE_ONLY"
QUALITY_REQUIRES_REVIEW = "REQUIRES_REVIEW"

EVIDENCE_QUALITY_STATUSES: tuple[str, ...] = (
    QUALITY_COMPLETE,
    QUALITY_INCOMPLETE,
    QUALITY_MISSING,
    QUALITY_DUPLICATE,
    QUALITY_CONTRADICTORY,
    QUALITY_TEMPLATE_ONLY,
    QUALITY_REQUIRES_REVIEW,
)

QUALITY_LABEL_FA: dict[str, str] = {
    QUALITY_COMPLETE: "شواهد کامل",
    QUALITY_INCOMPLETE: "شواهد ناقص",
    QUALITY_MISSING: "بدون شاهد",
    QUALITY_DUPLICATE: "شواهد تکراری",
    QUALITY_CONTRADICTORY: "شواهد متناقض",
    QUALITY_TEMPLATE_ONLY: "فقط قالب آماده",
    QUALITY_REQUIRES_REVIEW: "نیازمند بازبینی انسانی",
}

QUALITY_COLOR: dict[str, str] = {
    QUALITY_COMPLETE: "#22c55e",
    QUALITY_INCOMPLETE: "#f59e0b",
    QUALITY_MISSING: "#ef4444",
    QUALITY_DUPLICATE: "#a855f7",
    QUALITY_CONTRADICTORY: "#f43f5e",
    QUALITY_TEMPLATE_ONLY: "#38bdf8",
    QUALITY_REQUIRES_REVIEW: "#eab308",
}

CONSISTENCY_OK = "CONSISTENT"
CONSISTENCY_SOFT = "SOFT_INCONSISTENT"
CONSISTENCY_BAD = "INCONSISTENT"
CONSISTENCY_UNKNOWN = "UNKNOWN"

CONSISTENCY_LABEL_FA: dict[str, str] = {
    CONSISTENCY_OK: "سازگار",
    CONSISTENCY_SOFT: "ناسازگاری جزئی",
    CONSISTENCY_BAD: "متناقض",
    CONSISTENCY_UNKNOWN: "نامشخص",
}

# منابع شاهد
SOURCE_DATABASE = "database"
SOURCE_RUNTIME = "runtime_capture"
SOURCE_TEMPLATE = "template"
SOURCE_STATIC = "source_code"
SOURCE_UNKNOWN = "unknown"
SOURCE_MIXED = "mixed"

SOURCE_LABEL_FA: dict[str, str] = {
    SOURCE_DATABASE: "ثبت‌شده در پایگاه‌داده",
    SOURCE_RUNTIME: "ضبط زنده از پاسخ هدف",
    SOURCE_TEMPLATE: "قالب از پیش آماده (اجرا نشده)",
    SOURCE_STATIC: "استخراج از سورس‌کد",
    SOURCE_UNKNOWN: "منبع نامشخص",
    SOURCE_MIXED: "ترکیبی از چند منبع",
}

# ──────────────────────────────────────────────
# وزن معیارها — مجموع دقیقاً ۱۰۰
# هر معیار مستقل از شدت/اطمینان/اعتبارسنجی است.
# ──────────────────────────────────────────────
CRITERION_WEIGHTS: dict[str, float] = {
    "completeness": 25.0,        # کامل بودن اطلاعات مورد انتظار همان دسته
    "source_attributed": 15.0,   # مشخص بودن منبع شاهد
    "internal_consistency": 12.0,  # سازگاری اطلاعات ثبت‌شده
    "traceability": 12.0,        # قابلیت ردیابی (شناسه/مکان/پارامتر)
    "timestamped": 10.0,         # وجود زمان ثبت معتبر
    "uniqueness": 10.0,          # نبود داده تکراری
    "no_contradiction": 8.0,     # نبود تناقض صریح
    "analyzer_version": 8.0,     # مشخص بودن نسخه تحلیلگر
}

CRITERION_LABEL_FA: dict[str, str] = {
    "completeness": "کامل بودن اطلاعات",
    "source_attributed": "مشخص بودن منبع شاهد",
    "internal_consistency": "سازگاری اطلاعات",
    "traceability": "قابلیت ردیابی شاهد",
    "timestamped": "زمان ثبت معتبر",
    "uniqueness": "نبود داده تکراری",
    "no_contradiction": "نبود تناقض",
    "analyzer_version": "نسخه تحلیلگر",
}

assert abs(sum(CRITERION_WEIGHTS.values()) - 100.0) < 1e-9, "وزن معیارها باید ۱۰۰ شود"

SCORE_BANDS: tuple[tuple[float, str], ...] = (
    (85.0, "مستندات قوی"),
    (70.0, "مستندات قابل قبول"),
    (45.0, "مستندات ناقص"),
    (0.0, "مستندات ناکافی"),
)

# ──────────────────────────────────────────────
# انتظارات شواهد به تفکیک دسته / CWE
# ──────────────────────────────────────────────
EXPECTED_EVIDENCE: dict[str, dict[str, Any]] = {
    "sqli": {"types": ("request", "response"), "evidence_fields": ("request_data", "response_data"), "finding_fields": ("location",)},
    "xss": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "command_injection": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "path_traversal": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "ssrf": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "xxe": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "open_redirect": {"types": ("request", "response"), "evidence_fields": ("payload",), "finding_fields": ("location",)},
    "crlf": {"types": ("request", "response"), "evidence_fields": ("payload", "response_data"), "finding_fields": ("location",)},
    "idor": {"types": ("request", "response"), "evidence_fields": ("request_data", "response_data"), "finding_fields": ("location", "parameter")},
    "hardcoded_secret": {"types": ("raw", "source"), "evidence_fields": ("raw_data",), "finding_fields": ("location",)},
    "weak_crypto": {"types": ("raw", "source"), "evidence_fields": ("raw_data",), "finding_fields": ("location",)},
    "insecure_deserialization": {"types": ("raw", "source"), "evidence_fields": ("raw_data",), "finding_fields": ("location",)},
    "source_code": {"types": ("raw", "source"), "evidence_fields": ("raw_data",), "finding_fields": ("location",)},
    "tls": {"types": ("raw",), "evidence_fields": ("raw_data",), "finding_fields": ("location",)},
    "headers": {"types": ("response", "raw"), "evidence_fields": ("response_data",), "finding_fields": ("location",)},
    "cors": {"types": ("request", "response"), "evidence_fields": ("request_data", "response_data"), "finding_fields": ("location",)},
}

DEFAULT_EXPECTATION: dict[str, Any] = {
    "types": ("request", "raw", "response", "source", "diff"),
    "evidence_fields": (),
    "finding_fields": ("location",),
}

TEMPLATE_MARKERS: tuple[str, ...] = (
    "اجرا نشده",
    "not executed",
    "برای بازتولید دستی",
    "manual reproduction",
    "poc template",
)

_OBSERVED_TYPES: frozenset[str] = frozenset(
    {"request", "response", "raw", "diff", "source", "screenshot", "log"}
)

_HTTP_STATUS_RE = re.compile(r"\bHTTP/[12](?:\.\d)?\s+(\d{3})\b")
_REQUEST_LINE_RE = re.compile(
    r"^\s*(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE)\s+(\S+)", re.IGNORECASE
)
_QUERY_PARAM_RE = re.compile(r"[?&]([A-Za-z0-9_.\-\[\]]+)=")
_ISO_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")

_MODEL_FIELDS: tuple[str, ...] = (
    "id", "finding_id", "scan_id", "title", "description", "severity", "confidence",
    "category", "cwe_id", "cvss_score", "cvss_vector", "impact", "remediation",
    "location", "parameter", "http_method", "evidence_summary", "is_exploited",
    "risk_score", "created_at", "updated_at", "status", "validation", "note",
    "analyzer_version", "ev_type", "type", "request_data", "response_data",
    "payload", "raw_data", "extra_data", "evidences", "evidence",
    "evidence_quality", "evidence_quality_score", "assessment_reason",
    "evidence_source", "duplicate_count", "requires_review",
    "assessment_timestamp", "assessment_version", "missing_fields",
    "consistency_status",
)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _as_dict(obj: Any) -> dict[str, Any]:
    """تبدیل ORM / dataclass / dict به dict ساده بدون دسترسی تنبل (lazy load)."""
    if obj is None:
        return {}
    if isinstance(obj, Mapping):
        return dict(obj)
    out: dict[str, Any] = {}
    for key in _MODEL_FIELDS:
        if hasattr(obj, key):
            out[key] = getattr(obj, key)
    return out


def _evidence_list(finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = finding.get("evidences")
    if raw is None:
        raw = finding.get("evidence")
    if raw is None or isinstance(raw, Mapping):
        return []
    items: list[dict[str, Any]] = []
    for ev in raw:
        item = _as_dict(ev)
        if not item:
            continue
        if not item.get("ev_type") and item.get("type"):
            item["ev_type"] = item.get("type")
        items.append(item)
    return items


def normalize_evidence(ev: Mapping[str, Any]) -> dict[str, Any]:
    """نرمال‌سازی یک شاهد برای ارزیابی و اثرانگشت‌گذاری تکراری‌ها."""
    extra = ev.get("extra_data") or {}
    if not isinstance(extra, Mapping):
        extra = {}
    return {
        "id": _text(ev.get("id")),
        "type": _text(ev.get("ev_type") or ev.get("type")).lower() or "unknown",
        "title": _text(ev.get("title")),
        "request_data": _text(ev.get("request_data")),
        "response_data": _text(ev.get("response_data")),
        "payload": _text(ev.get("payload")),
        "raw_data": _text(ev.get("raw_data")),
        "created_at": ev.get("created_at"),
        "extra": dict(extra),
    }


def evidence_fingerprint(ev: Mapping[str, Any]) -> str:
    """اثرانگشت محتوایی شاهد — برای شناسایی تکراری‌های کامل."""
    payload = "|".join(
        [
            _text(ev.get("type") or ev.get("ev_type")).lower(),
            re.sub(r"\s+", " ", _text(ev.get("title"))).lower(),
            re.sub(r"\s+", " ", _text(ev.get("request_data"))),
            re.sub(r"\s+", " ", _text(ev.get("response_data"))),
            re.sub(r"\s+", " ", _text(ev.get("payload"))),
            re.sub(r"\s+", " ", _text(ev.get("raw_data"))),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()


def is_template_evidence(ev: Mapping[str, Any]) -> bool:
    """آیا این شاهد صرفاً یک قالب تولیدشده است (نه مشاهده واقعی)؟"""
    extra = ev.get("extra") if "extra" in ev else (ev.get("extra_data") or {})
    ev_type = _text(ev.get("type") or ev.get("ev_type")).lower()
    if isinstance(extra, Mapping):
        if extra.get("executed") is False and ev_type == "poc":
            return True
        if _text(extra.get("source")) == SOURCE_TEMPLATE or _text(extra.get("origin")) == "template":
            return True
    blob = " ".join([_text(ev.get("title")), _text(ev.get("raw_data"))[:400], ev_type]).lower()
    if any(marker in blob for marker in TEMPLATE_MARKERS):
        return True
    if ev_type == "poc":
        return not (_text(ev.get("request_data")) or _text(ev.get("response_data")))
    return False


def evidence_source_of(ev: Mapping[str, Any]) -> str:
    extra = ev.get("extra") if "extra" in ev else (ev.get("extra_data") or {})
    if isinstance(extra, Mapping):
        for key in ("source", "origin", "collector"):
            value = _text(extra.get(key)).lower()
            if value in SOURCE_LABEL_FA:
                return value
        if _text(extra.get("analyzer")) or _text(extra.get("engine")):
            return SOURCE_RUNTIME
    ev_type = _text(ev.get("type") or ev.get("ev_type")).lower()
    if is_template_evidence(ev):
        return SOURCE_TEMPLATE
    if ev_type in {"source", "raw"} and not _text(ev.get("request_data")):
        return SOURCE_STATIC
    if ev_type in {"request", "response", "diff"}:
        return SOURCE_RUNTIME
    if ev_type:
        return SOURCE_DATABASE
    return SOURCE_UNKNOWN


def parse_http_status(response_data: str) -> int | None:
    match = _HTTP_STATUS_RE.search(response_data or "")
    return int(match.group(1)) if match else None


def parse_request_method(request_data: str) -> str:
    match = _REQUEST_LINE_RE.match(request_data or "")
    return match.group(1).upper() if match else ""


def parse_request_params(request_data: str) -> set[str]:
    params = set(_QUERY_PARAM_RE.findall(request_data or ""))
    body = ""
    if "\r\n\r\n" in (request_data or ""):
        body = request_data.split("\r\n\r\n", 1)[1]
    elif "\n\n" in (request_data or ""):
        body = request_data.split("\n\n", 1)[1]
    if body and "=" in body:
        for chunk in body.split("&"):
            if "=" in chunk:
                params.add(chunk.split("=", 1)[0].strip())
    return params


def _valid_timestamp(value: Any) -> bool:
    if isinstance(value, datetime):
        return True
    return bool(_ISO_DATETIME_RE.match(_text(value)))


def _band(score: float) -> str:
    for threshold, label in SCORE_BANDS:
        if score >= threshold:
            return label
    return SCORE_BANDS[-1][1]


@dataclass
class CriterionResult:
    key: str
    label_fa: str
    weight: float
    earned: float
    detail_fa: str

    @property
    def ratio(self) -> float:
        return round(self.earned / self.weight, 4) if self.weight else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label_fa": self.label_fa,
            "weight": self.weight,
            "earned": round(self.earned, 2),
            "ratio": self.ratio,
            "detail_fa": self.detail_fa,
        }


@dataclass
class EvidenceQualityAssessment:
    finding_id: str
    evidence_quality: str
    evidence_quality_score: float
    assessment_reason: str
    evidence_source: str
    duplicate_count: int
    requires_review: bool
    missing_fields: list[str] = field(default_factory=list)
    consistency_status: str = CONSISTENCY_UNKNOWN
    assessment_timestamp: datetime = field(default_factory=utcnow)
    assessment_version: str = ASSESSMENT_VERSION
    evidence_count: int = 0
    evidence_titles: list[str] = field(default_factory=list)
    evidence_summary: str = ""
    criteria: list[CriterionResult] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    soft_flags: list[str] = field(default_factory=list)
    review_reasons: list[str] = field(default_factory=list)

    @property
    def score_band_fa(self) -> str:
        return _band(self.evidence_quality_score)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "evidence_quality": self.evidence_quality,
            "evidence_quality_label_fa": QUALITY_LABEL_FA.get(self.evidence_quality, ""),
            "evidence_quality_color": QUALITY_COLOR.get(self.evidence_quality, "#94a3b8"),
            "evidence_quality_score": self.evidence_quality_score,
            "score_band_fa": self.score_band_fa,
            "assessment_reason": self.assessment_reason,
            "evidence_source": self.evidence_source,
            "evidence_source_label_fa": SOURCE_LABEL_FA.get(self.evidence_source, ""),
            "duplicate_count": self.duplicate_count,
            "requires_review": self.requires_review,
            "missing_fields": list(self.missing_fields),
            "consistency_status": self.consistency_status,
            "consistency_status_label_fa": CONSISTENCY_LABEL_FA.get(self.consistency_status, ""),
            "assessment_timestamp": self.assessment_timestamp.isoformat(),
            "assessment_version": self.assessment_version,
            "evidence_count": self.evidence_count,
            "evidence_titles": list(self.evidence_titles),
            "evidence_summary": self.evidence_summary,
            "criteria": [c.to_dict() for c in self.criteria],
            "contradictions": list(self.contradictions),
            "soft_flags": list(self.soft_flags),
            "review_reasons": list(self.review_reasons),
            "disclaimer_fa": (
                "این امتیاز فقط کیفیت مستندات را نشان می‌دهد و احتمال واقعی بودن "
                "آسیب‌پذیری نیست؛ تأیید یا رد یافته فقط با بازبینی انسانی ممکن است."
            ),
        }


def _expectation_for(finding: Mapping[str, Any]) -> dict[str, Any]:
    category = _text(finding.get("category")).lower()
    if category in EXPECTED_EVIDENCE:
        return EXPECTED_EVIDENCE[category]
    blob = (category + " " + _text(finding.get("cwe_id"))).lower()
    for key, value in EXPECTED_EVIDENCE.items():
        if key and key in blob:
            return value
    return DEFAULT_EXPECTATION


def assess_finding(
    finding: Any,
    *,
    external_duplicate_count: int = 0,
    now: datetime | None = None,
) -> EvidenceQualityAssessment:
    """ارزیابی کیفیت شواهد یک یافته — کاملاً آفلاین و قطعی."""
    data = _as_dict(finding)
    finding_id = _text(data.get("id")) or _text(data.get("finding_id"))
    evidences = [normalize_evidence(ev) for ev in _evidence_list(data)]
    timestamp = now or utcnow()

    expectation = _expectation_for(data)
    required_types: tuple[str, ...] = tuple(expectation.get("types") or ())
    required_ev_fields: tuple[str, ...] = tuple(expectation.get("evidence_fields") or ())
    required_finding_fields: tuple[str, ...] = tuple(expectation.get("finding_fields") or ())

    observed = [ev for ev in evidences if ev["type"] in _OBSERVED_TYPES]
    templates = [ev for ev in evidences if is_template_evidence(ev)]

    # ── تکراری‌ها ───────────────────────────────
    fingerprints: dict[str, list[str]] = {}
    for ev in evidences:
        fingerprints.setdefault(evidence_fingerprint(ev), []).append(ev["id"] or "(بدون شناسه)")
    duplicate_pairs = sum(len(ids) - 1 for ids in fingerprints.values() if len(ids) > 1)
    duplicate_count = duplicate_pairs + max(0, int(external_duplicate_count))
    unique_evidences = len(fingerprints)

    # ── منبع شواهد ──────────────────────────────
    sources = {evidence_source_of(ev) for ev in evidences}
    sources.discard("")
    if not sources:
        evidence_source = SOURCE_UNKNOWN
    elif len(sources) == 1:
        evidence_source = next(iter(sources))
    else:
        evidence_source = SOURCE_MIXED

    # ── تناقض‌ها ────────────────────────────────
    contradictions: list[str] = []
    soft_flags: list[str] = []

    is_exploited = bool(data.get("is_exploited"))
    executed_evidence = any(
        (ev["extra"].get("executed") is True) or ev["type"] == "response" for ev in evidences
    )
    if is_exploited and not executed_evidence:
        contradictions.append(
            "یافته با وضعیت «اکسپلویت شده» ثبت شده ولی هیچ شاهد اجرایی یا پاسخ مشاهده‌شده‌ای وجود ندارد."
        )

    expected_status: int | None = None
    for ev in evidences:
        raw = ev["extra"].get("expected_status") or ev["extra"].get("expected_http_status")
        if raw is not None:
            try:
                expected_status = int(raw)
                break
            except (TypeError, ValueError):
                expected_status = None
    actual_statuses = {parse_http_status(ev["response_data"]) for ev in evidences if ev["response_data"]}
    actual_statuses.discard(None)
    if expected_status is not None and actual_statuses and expected_status not in actual_statuses:
        contradictions.append(
            f"کد وضعیت انتظار {expected_status} بود ولی پاسخ(های) ثبت‌شده کد "
            f"{'/'.join(str(s) for s in sorted(actual_statuses))} را نشان می‌دهد."
        )
    if len(actual_statuses) > 1:
        payloads = {_text(ev["payload"]) for ev in evidences if ev["response_data"]}
        if len(payloads) <= 1:
            contradictions.append("برای یک درخواست یکسان، چند پاسخ با کد وضعیت متفاوت ثبت شده است.")

    declared_method = _text(data.get("http_method")).upper()
    captured_methods = {parse_request_method(ev["request_data"]) for ev in evidences if ev["request_data"]}
    captured_methods.discard("")
    if declared_method and captured_methods and declared_method not in captured_methods:
        contradictions.append(
            f"متد ثبت‌شده روی یافته ({declared_method}) با متد مشاهده‌شده در درخواست شاهد "
            f"({'/'.join(sorted(captured_methods))}) نمی‌خواند."
        )

    declared_param = _text(data.get("parameter"))
    captured_params: set[str] = set()
    for ev in evidences:
        captured_params |= parse_request_params(ev["request_data"])
    if declared_param and captured_params and declared_param not in captured_params:
        soft_flags.append(
            f"پارامتر «{declared_param}» در درخواست(های) ثبت‌شده دیده نمی‌شود؛ "
            "ممکن است شاهد به همان درخواست مربوط نباشد."
        )

    if evidences and not observed and not templates:
        soft_flags.append("نوع شواهد ثبت‌شده ناشناخته است و قابل دسته‌بندی نبود.")

    if is_exploited and evidence_source == SOURCE_TEMPLATE:
        contradictions.append("منبع تمام شواهد «قالب آماده» است، پس ادعای اکسپلویت پشتیبانی نمی‌شود.")

    if _valid_timestamp(data.get("created_at")):
        bad_times = [ev for ev in evidences if ev["created_at"] is not None and not _valid_timestamp(ev["created_at"])]
        if bad_times:
            soft_flags.append(f"زمان ثبت {len(bad_times)} شاهد در قالب معتبر نیست.")

    if contradictions:
        consistency_status = CONSISTENCY_BAD
    elif soft_flags:
        consistency_status = CONSISTENCY_SOFT
    elif evidences:
        consistency_status = CONSISTENCY_OK
    else:
        consistency_status = CONSISTENCY_UNKNOWN

    # ── فیلدهای مفقود ───────────────────────────
    missing_fields: list[str] = []
    for fname in required_finding_fields:
        if not _text(data.get(fname)):
            missing_fields.append(fname)
    # یک ردیف شاهد می‌تواند هم‌زمان request_data و response_data داشته باشد؛
    # بنابراین نوع‌های «مستنتج از محتوا» هم موجود حساب می‌شوند.
    present_types = {ev["type"] for ev in observed}
    for ev in evidences:
        if ev["request_data"]:
            present_types.add("request")
        if ev["response_data"]:
            present_types.add("response")
        if ev["raw_data"]:
            present_types.add("raw")
        if ev["payload"] and ev["type"] == "poc":
            present_types.add("poc")
    missing_types = [t for t in required_types if t not in present_types]
    if missing_types:
        missing_fields.append("evidence_type:" + ",".join(missing_types))
    if required_ev_fields:
        field_hits = {f for f in required_ev_fields if any(_text(ev.get(f)) for ev in observed)}
        for f in required_ev_fields:
            if f not in field_hits:
                missing_fields.append(f"evidence_field:{f}")
    if not _text(data.get("evidence_summary")) and not evidences:
        missing_fields.append("evidence_summary")
    has_version = bool(_text(data.get("analyzer_version"))) or any(
        _text(ev["extra"].get("analyzer_version")) for ev in evidences
    )
    if not has_version:
        missing_fields.append("analyzer_version")

    criteria: list[CriterionResult] = []

    # ۱) کامل بودن اطلاعات (۲۵)
    w = CRITERION_WEIGHTS["completeness"]
    if not evidences:
        earned, detail = 0.0, "هیچ شاهدی ثبت نشده است؛ امکان سنجش کامل بودن وجود ندارد."
    else:
        total_checks = len(required_types) + len(required_ev_fields) + len(required_finding_fields)
        failed = (
            len(missing_types)
            + sum(1 for f in required_ev_fields if f"evidence_field:{f}" in missing_fields)
            + sum(1 for f in required_finding_fields if f in missing_fields)
        )
        if total_checks <= 0:
            earned, detail = w * 0.7, "انتظار خاصی برای این دسته تعریف نشده؛ فقط حضور شاهد سنجیده شد."
        else:
            earned = round(w * max(0.0, (total_checks - failed) / total_checks), 2)
            detail = (
                f"{total_checks - failed} از {total_checks} مورد انتظاری موجود است"
                + (f"؛ موارد مفقود: {', '.join(missing_fields[:6])}" if failed else "")
            )
    criteria.append(CriterionResult("completeness", CRITERION_LABEL_FA["completeness"], w, earned, detail))

    # ۲) مشخص بودن منبع شاهد (۱۵)
    w = CRITERION_WEIGHTS["source_attributed"]
    if not evidences:
        earned, detail = 0.0, "منبعی برای ثبت وجود ندارد."
    elif evidence_source == SOURCE_UNKNOWN:
        earned, detail = w * 0.25, "نوع/منبع شواهد مشخص نشده است."
    elif evidence_source == SOURCE_TEMPLATE:
        earned, detail = w * 0.6, "منبع مشخص است اما همه شواهد از قالب آماده‌اند (مشاهده واقعی نیست)."
    elif evidence_source == SOURCE_MIXED:
        earned, detail = w * 0.85, "شواهد از چند منبع مختلف ثبت شده‌اند (قالب + مشاهده)."
    else:
        attributed = sum(1 for ev in evidences if evidence_source_of(ev) not in (SOURCE_UNKNOWN, ""))
        earned = round(w * (attributed / len(evidences)), 2)
        detail = f"{attributed} از {len(evidences)} شاهد منبع مشخص دارند ({SOURCE_LABEL_FA.get(evidence_source, '')})."
    criteria.append(CriterionResult("source_attributed", CRITERION_LABEL_FA["source_attributed"], w, earned, detail))

    # ۳) سازگاری اطلاعات (۱۲)
    w = CRITERION_WEIGHTS["internal_consistency"]
    if consistency_status == CONSISTENCY_OK:
        earned, detail = w, "اطلاعات یافته و شواهد با هم سازگارند."
    elif consistency_status == CONSISTENCY_SOFT:
        earned, detail = w * 0.5, "ناسازگاری جزئی: " + soft_flags[0]
    elif consistency_status == CONSISTENCY_BAD:
        earned, detail = 0.0, "ناسازگاری جدی: " + contradictions[0]
    else:
        earned, detail = 0.0, "داده‌ای برای سنجش سازگاری وجود ندارد."
    criteria.append(CriterionResult("internal_consistency", CRITERION_LABEL_FA["internal_consistency"], w, earned, detail))

    # ۴) قابلیت ردیابی (۱۲)
    w = CRITERION_WEIGHTS["traceability"]
    trace_fields = ("id", "title", "location", "cwe_id", "category")
    have = sum(1 for f in trace_fields if _text(data.get(f)))
    ev_ids = sum(1 for ev in evidences if ev["id"])
    ev_ratio = (ev_ids / len(evidences)) if evidences else 0.0
    earned = round(w * (0.6 * (have / len(trace_fields)) + 0.4 * ev_ratio), 2)
    detail = (
        f"{have} از {len(trace_fields)} فیلد ردیابی یافته پر است"
        + (f"؛ {ev_ids} از {len(evidences)} شاهد شناسه یکتا دارند." if evidences else "؛ شاهدی وجود ندارد.")
    )
    criteria.append(CriterionResult("traceability", CRITERION_LABEL_FA["traceability"], w, earned, detail))

    # ۵) زمان ثبت معتبر (۱۰)
    w = CRITERION_WEIGHTS["timestamped"]
    if not evidences:
        earned = w * 0.5 if _valid_timestamp(data.get("created_at")) else 0.0
        detail = "فقط زمان ثبت خود یافته بررسی شد (شاهدی وجود ندارد)."
    else:
        timed = sum(1 for ev in evidences if _valid_timestamp(ev["created_at"]))
        earned = round(w * (timed / len(evidences)), 2)
        detail = f"{timed} از {len(evidences)} شاهد زمان ثبت معتبر دارند."
    criteria.append(CriterionResult("timestamped", CRITERION_LABEL_FA["timestamped"], w, earned, detail))

    # ۶) نبود داده تکراری (۱۰)
    w = CRITERION_WEIGHTS["uniqueness"]
    if not evidences:
        earned, detail = 0.0, "شاهدی برای سنجش یکتایی وجود ندارد."
    elif duplicate_pairs == 0 and external_duplicate_count == 0:
        earned, detail = w, "هیچ شاهد تکراری یافت نشد."
    else:
        ratio = unique_evidences / len(evidences)
        penalty = 0.5 if external_duplicate_count else 0.0
        earned = round(w * max(0.0, ratio - penalty), 2)
        detail = (
            f"{duplicate_pairs} شاهد کاملاً تکراری در همین یافته و "
            f"{external_duplicate_count} یافته هم‌گروه در سطح اسکن وجود دارد "
            f"({unique_evidences} شاهد یکتا از {len(evidences)})."
        )
    criteria.append(CriterionResult("uniqueness", CRITERION_LABEL_FA["uniqueness"], w, earned, detail))

    # ۷) نبود تناقض (۸)
    w = CRITERION_WEIGHTS["no_contradiction"]
    if not evidences:
        earned, detail = 0.0, "بدون شاهد، تناقضی هم قابل سنجش نیست."
    elif contradictions:
        earned, detail = 0.0, f"{len(contradictions)} تناقض صریح شناسایی شد."
    elif soft_flags:
        earned, detail = round(w * 0.6, 2), f"{len(soft_flags)} نشانه نرم ناسازگاری وجود دارد."
    else:
        earned, detail = w, "تناقضی میان اطلاعات ثبت‌شده دیده نشد."
    criteria.append(CriterionResult("no_contradiction", CRITERION_LABEL_FA["no_contradiction"], w, earned, detail))

    # ۸) نسخه تحلیلگر (۸)
    w = CRITERION_WEIGHTS["analyzer_version"]
    versioned = _text(data.get("analyzer_version")) or next(
        (_text(ev["extra"].get("analyzer_version")) for ev in evidences if _text(ev["extra"].get("analyzer_version"))),
        "",
    )
    engine_named = next(
        (_text(ev["extra"].get("analyzer")) or _text(ev["extra"].get("engine")) for ev in evidences
         if _text(ev["extra"].get("analyzer")) or _text(ev["extra"].get("engine"))),
        "",
    )
    if versioned:
        earned, detail = w, f"نسخه تحلیلگر ثبت شده است: {versioned}"
    elif engine_named:
        earned, detail = round(w * 0.5, 2), f"نام تحلیلگر ({engine_named}) هست ولی شماره نسخه ثبت نشده."
    else:
        earned, detail = 0.0, "نسخه تحلیلگر تولیدکننده شاهد مشخص نیست."
    criteria.append(CriterionResult("analyzer_version", CRITERION_LABEL_FA["analyzer_version"], w, earned, detail))

    score = float(min(100.0, max(0.0, round(sum(c.earned for c in criteria), 2))))

    # ── تعیین وضعیت (ترتیب قطعی و مستند) ────────
    if contradictions:
        status = QUALITY_CONTRADICTORY
    elif not evidences:
        status = QUALITY_MISSING
    elif duplicate_pairs >= 1 and unique_evidences * 2 <= len(evidences):
        status = QUALITY_DUPLICATE
    elif not observed and templates:
        status = QUALITY_TEMPLATE_ONLY
    elif missing_fields or missing_types:
        status = QUALITY_INCOMPLETE
    elif soft_flags:
        status = QUALITY_REQUIRES_REVIEW
    else:
        status = QUALITY_COMPLETE

    # ── نیاز به بازبینی (تصمیم بازبین انسانی بازنویسی نمی‌شود) ──
    review_reasons: list[str] = []
    if contradictions:
        review_reasons.append("تناقض بین اطلاعات ثبت‌شده وجود دارد و تصمیم خودکار ممکن نیست.")
    if not evidences:
        review_reasons.append("هیچ شاهدی ثبت نشده است.")
    if status == QUALITY_TEMPLATE_ONLY:
        review_reasons.append("فقط قالب آماده وجود دارد و مشاهده واقعی ثبت نشده است.")
    if duplicate_pairs:
        review_reasons.append("شواهد تکراری وجود دارد؛ باید مشخص شود کدام شاهد مرجع است.")
    review_reasons.extend(soft_flags)
    if 40.0 <= score < 70.0 and status != QUALITY_COMPLETE:
        review_reasons.append("امتیاز کیفیت در بازه میانی است و قضاوت قطعی ممکن نیست.")
    requires_review = bool(review_reasons)

    # ── دلیل فارسی ──────────────────────────────
    parts = [
        f"وضعیت شواهد: {QUALITY_LABEL_FA[status]}.",
        f"{len(evidences)} شاهد ثبت شده که {unique_evidences} مورد آن یکتا است"
        + (f" و {duplicate_pairs} مورد تکراری است." if duplicate_pairs else "."),
        f"منبع شواهد: {SOURCE_LABEL_FA.get(evidence_source, evidence_source)}.",
        f"سازگاری: {CONSISTENCY_LABEL_FA[consistency_status]}.",
    ]
    if missing_fields:
        parts.append("اطلاعات مفقود: " + "، ".join(missing_fields[:8]) + ".")
    if contradictions:
        parts.append("تناقض: " + contradictions[0])
    low = sorted(criteria, key=lambda c: c.ratio)[:2]
    if low and low[0].ratio < 0.999:
        parts.append("ضعیف‌ترین معیارها: " + "؛ ".join(f"{c.label_fa} ({c.detail_fa})" for c in low))
    parts.append(f"امتیاز کیفیت مستندات: {score} از ۱۰۰ — {_band(score)}.")
    parts.append("این امتیاز احتمال واقعی بودن آسیب‌پذیری نیست و جای تصمیم بازبین انسانی را نمی‌گیرد.")
    reason = " ".join(parts)

    return EvidenceQualityAssessment(
        finding_id=finding_id,
        evidence_quality=status,
        evidence_quality_score=score,
        assessment_reason=reason,
        evidence_source=evidence_source,
        duplicate_count=int(duplicate_count),
        requires_review=requires_review,
        missing_fields=missing_fields,
        consistency_status=consistency_status,
        assessment_timestamp=timestamp,
        evidence_count=len(evidences),
        evidence_titles=[ev["title"] for ev in evidences if ev["title"]][:12],
        evidence_summary=_text(data.get("evidence_summary")),
        criteria=criteria,
        contradictions=contradictions,
        soft_flags=soft_flags,
        review_reasons=review_reasons,
    )


def assess_many(
    findings: Iterable[Any],
    *,
    duplicate_counts: Mapping[str, int] | None = None,
    now: datetime | None = None,
) -> list[EvidenceQualityAssessment]:
    """ارزیابی دسته‌ای — بدون ارسال هیچ درخواست شبکه‌ای."""
    counts = duplicate_counts or {}
    stamp = now or utcnow()
    return [
        assess_finding(
            f,
            external_duplicate_count=int(counts.get(_text(_as_dict(f).get("id")), 0)),
            now=stamp,
        )
        for f in findings
    ]


def summarize(assessments: Sequence[EvidenceQualityAssessment]) -> dict[str, Any]:
    """جمع‌بندی آماری برای داشبورد — همه اعداد از ارزیابی واقعی می‌آیند."""
    total = len(assessments)
    by_status: dict[str, int] = {s: 0 for s in EVIDENCE_QUALITY_STATUSES}
    by_source: dict[str, int] = {}
    by_consistency: dict[str, int] = {}
    review = duplicates = 0
    score_sum = 0.0
    for a in assessments:
        by_status[a.evidence_quality] = by_status.get(a.evidence_quality, 0) + 1
        by_source[a.evidence_source] = by_source.get(a.evidence_source, 0) + 1
        by_consistency[a.consistency_status] = by_consistency.get(a.consistency_status, 0) + 1
        review += 1 if a.requires_review else 0
        duplicates += a.duplicate_count
        score_sum += a.evidence_quality_score
    return {
        "total_findings": total,
        "by_status": by_status,
        "by_status_label_fa": {QUALITY_LABEL_FA[k]: v for k, v in by_status.items()},
        "by_source": by_source,
        "by_consistency": by_consistency,
        "requires_review": review,
        "duplicate_evidence_total": duplicates,
        "average_quality_score": round(score_sum / total, 2) if total else None,
        "assessment_version": ASSESSMENT_VERSION,
        "note_fa": "میانگین امتیاز کیفیت، درصد آسیب‌پذیری واقعی نیست؛ فقط کیفیت مستندات را نشان می‌دهد.",
    }


def assessment_up_to_date(row: Mapping[str, Any], *, finding_updated_at: Any = None) -> bool:
    """
    جلوگیری از ثبت چندباره ارزیابی یکسان.
    اگر نسخه ارزیابی و زمان آن با آخرین تغییر یافته هم‌خوان باشد، ارزیابی مجدد لازم نیست.
    """
    if _text(row.get("assessment_version")) != ASSESSMENT_VERSION:
        return False
    if not _valid_timestamp(row.get("assessment_timestamp")):
        return False
    if finding_updated_at is None:
        return True
    stamp = row.get("assessment_timestamp")
    if isinstance(stamp, str):
        try:
            stamp = datetime.fromisoformat(stamp)
        except ValueError:
            return False
    if not isinstance(stamp, datetime) or not isinstance(finding_updated_at, datetime):
        return False
    return stamp >= finding_updated_at
