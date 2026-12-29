"""
چارچوب ارزیابی آفلاین دقت انجین‌ها — مرحله ۵.

ویژگی‌ها:
  • فقط با داده مصنوعی و نتایج از پیش مشخص (ground truth) کار می‌کند.
  • هیچ درخواست شبکه‌ای به هیچ هدفی ارسال نمی‌شود.
  • اگر داده مرجع معتبر وجود نداشته باشد، وضعیت UNVERIFIED ثبت می‌شود و
    هیچ درصد موفقیت یا امتیاز دقت ساختگی تولید نمی‌گردد.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

STATUS_VERIFIED = "VERIFIED"
STATUS_UNVERIFIED = "UNVERIFIED"
STATUS_PARTIAL = "PARTIAL"

HARNESS_VERSION = "1.0.0"


@dataclass(frozen=True)
class SyntheticCase:
    """یک مورد آزمون آفلاین با برچسب مرجع از پیش مشخص."""

    case_id: str
    engine: str
    payload: dict[str, Any]
    expected_positive: bool
    ground_truth_source: str
    expected_evidence_types: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "engine": self.engine,
            "expected_positive": self.expected_positive,
            "ground_truth_source": self.ground_truth_source,
            "payload": dict(self.payload),
        }


@dataclass
class EngineMetrics:
    engine: str
    status: str
    sample_size: int
    true_positive: int = 0
    true_negative: int = 0
    false_positive: int = 0
    false_negative: int = 0
    precision: float | None = None
    recall: float | None = None
    f1_score: float | None = None
    accuracy: float | None = None
    evidence_completeness: float | None = None
    duplicate_rate: float | None = None
    ground_truth_source: str = ""
    notes_fa: list[str] = field(default_factory=list)
    unverified_reason_fa: str = ""

    def to_dict(self) -> dict[str, Any]:
        status_fa = {
            STATUS_VERIFIED: "ارزیابی‌شده با داده مرجع",
            STATUS_UNVERIFIED: "ارزیابی‌نشده (داده مرجع معتبر نیست)",
            STATUS_PARTIAL: "ارزیابی جزئی",
        }
        return {
            "engine": self.engine,
            "status": self.status,
            "status_label_fa": status_fa.get(self.status, self.status),
            "sample_size": self.sample_size,
            "true_positive": self.true_positive,
            "true_negative": self.true_negative,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "accuracy": self.accuracy,
            "evidence_completeness": self.evidence_completeness,
            "duplicate_rate": self.duplicate_rate,
            "ground_truth_source": self.ground_truth_source,
            "notes_fa": list(self.notes_fa),
            "unverified_reason_fa": self.unverified_reason_fa,
            "disclaimer_fa": (
                "این اعداد فقط روی مجموعه مصنوعی آفلاین اندازه‌گیری شده‌اند و "
                "نشان‌دهنده دقت روی اهداف واقعی نیستند."
            ),
        }


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 4)


def compute_metrics(
    engine: str,
    cases: Sequence[SyntheticCase],
    predictions: Sequence[dict[str, Any]],
    *,
    ground_truth_source: str = "",
) -> EngineMetrics:
    """
    محاسبه TP/TN/FP/FN و Precision/Recall/F1 فقط در صورت وجود داده مرجع معتبر.
    `predictions` باید هم‌ترتیب `cases` باشد و کلیدهای
    `predicted_positive` و (اختیاری) `evidence_complete` / `duplicate` را داشته باشد.
    """
    if not cases:
        return EngineMetrics(
            engine=engine,
            status=STATUS_UNVERIFIED,
            sample_size=0,
            ground_truth_source=ground_truth_source,
            unverified_reason_fa="هیچ مورد آزمون مرجعی برای این انجین ثبت نشده است.",
        )

    if len(cases) != len(predictions):
        return EngineMetrics(
            engine=engine,
            status=STATUS_UNVERIFIED,
            sample_size=len(cases),
            ground_truth_source=ground_truth_source,
            unverified_reason_fa=(
                f"تعداد پیش‌بینی‌ها ({len(predictions)}) با تعداد موارد مرجع ({len(cases)}) "
                "یکی نیست؛ محاسبه دقت امکان‌پذیر نیست."
            ),
        )

    unlabeled = [c for c in cases if not c.ground_truth_source]
    if unlabeled:
        return EngineMetrics(
            engine=engine,
            status=STATUS_UNVERIFIED,
            sample_size=len(cases),
            ground_truth_source=ground_truth_source,
            unverified_reason_fa=(
                f"{len(unlabeled)} مورد فاقد برچسب مرجع معتبر است؛ "
                "بدون مرجع، هیچ امتیازی تولید نمی‌شود."
            ),
        )

    tp = tn = fp = fn = 0
    complete = 0
    duplicates = 0
    notes: list[str] = []
    for case, prediction in zip(cases, predictions, strict=True):
        predicted = bool(prediction.get("predicted_positive"))
        actual = bool(case.expected_positive)
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
        if prediction.get("evidence_complete") is True:
            complete += 1
        elif prediction.get("evidence_complete") is None and case.expected_evidence_types:
            notes.append(f"مورد {case.case_id}: وضعیت کامل بودن شاهد گزارش نشد.")
        if prediction.get("duplicate") is True:
            duplicates += 1

    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1: float | None = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = round(2 * precision * recall / (precision + recall), 4)
    elif precision == 0.0 and recall == 0.0:
        f1 = 0.0

    status = STATUS_VERIFIED
    if notes:
        status = STATUS_PARTIAL

    return EngineMetrics(
        engine=engine,
        status=status,
        sample_size=len(cases),
        true_positive=tp,
        true_negative=tn,
        false_positive=fp,
        false_negative=fn,
        precision=precision,
        recall=recall,
        f1_score=f1,
        accuracy=_ratio(tp + tn, len(cases)),
        evidence_completeness=_ratio(complete, len(cases)),
        duplicate_rate=_ratio(duplicates, len(cases)),
        ground_truth_source=ground_truth_source or "synthetic-offline",
        notes_fa=sorted(set(notes))[:20],
        unverified_reason_fa="" if status != STATUS_UNVERIFIED else "داده مرجع کافی نیست.",
    )


# ──────────────────────────────────────────────
# مجموعه داده مصنوعی قطعی (بدون شبکه، بدون هدف خارجی)
# ──────────────────────────────────────────────
def synthetic_case_bank(*, seed: int = 20261228, per_engine: int = 40) -> dict[str, list[SyntheticCase]]:
    """
    بانک موارد مصنوعی با برچسب مرجع. `seed` ثابت است تا نتایج بازتولیدپذیر باشند.
    هیچ داده‌ای از هدف واقعی در آن وجود ندارد.
    """
    rng = random.Random(seed)
    bank: dict[str, list[SyntheticCase]] = {}

    # انجین‌هایی که منطقشان «تابع خالص آفلاین» است و می‌توانند واقعاً سنجیده شوند
    pure_engines = {
        "severity_rubric": "backend/core/severity_rubric.py",
        "risk_scorer": "backend/core/risk_scorer.py",
        "evidence_quality": "backend/core/evidence_quality.py",
        "dedup": "backend/core/dedup.py",
        "csv_export": "backend/core/csv_export.py",
        "source_rules": "backend/core/source_rules.py",
    }

    categories = ("sqli", "xss", "hardcoded_secret", "command_injection", "path_traversal", "cors")
    severities = ("critical", "high", "medium", "low", "info")

    for engine in pure_engines:
        cases: list[SyntheticCase] = []
        for index in range(per_engine):
            positive = rng.random() < 0.5
            category = rng.choice(categories)
            cases.append(
                SyntheticCase(
                    case_id=f"{engine}-{index:03d}",
                    engine=engine,
                    payload={
                        "category": category,
                        "severity": rng.choice(severities),
                        "title": f"مورد مصنوعی {index} ({category})",
                        "location": f"/synthetic/path/{index % 7}",
                        "parameter": f"p{index % 5}",
                        "evidence_types": ["request", "response"] if positive else [],
                        "duplicate_of": (
                            cases[index - 1].case_id if positive and index > 0 and index % 4 == 0 else ""
                        ),
                    },
                    expected_positive=positive,
                    ground_truth_source="synthetic-labeled",
                    expected_evidence_types=("request", "response") if positive else (),
                )
            )
        bank[engine] = cases

    # انجین‌های شبکه‌محور: بدون داده مرجع معتبر → UNVERIFIED
    for engine in (
        "sqli", "xss", "ssrf", "xxe", "command_injection", "path_traversal",
        "request_smuggling", "cors_analyzer", "tls_analyzer", "crawler",
        "jwt", "csrf", "idor", "default_creds", "content_discovery",
    ):
        bank[engine] = []

    return bank


def unverified_engines_report(bank: Mapping[str, Sequence[SyntheticCase]]) -> list[EngineMetrics]:
    """برای انجین‌هایی که داده مرجع ندارند، صراحتاً UNVERIFIED ثبت می‌شود."""
    out: list[EngineMetrics] = []
    for engine, cases in bank.items():
        if not cases:
            out.append(
                EngineMetrics(
                    engine=engine,
                    status=STATUS_UNVERIFIED,
                    sample_size=0,
                    ground_truth_source="",
                    unverified_reason_fa=(
                        "این انجین برای کار به درخواست زنده به هدف نیاز دارد. ارسال درخواست "
                        "به اهداف خارجی در این ارزیابی ممنوع است، بنابراین هیچ داده مرجع "
                        "معتبری وجود ندارد و هیچ درصد دقتی تولید نمی‌شود."
                    ),
                )
            )
    return out


def run_offline_evaluation(
    predictors: Mapping[str, Callable[[SyntheticCase], dict[str, Any]]],
    *,
    seed: int = 20261228,
    per_engine: int = 40,
) -> dict[str, Any]:
    """
    اجرای کامل ارزیابی آفلاین. برای انجین‌هایی که پیش‌بینی‌کننده ثبت نشده،
    وضعیت UNVERIFIED برمی‌گردد (نه امتیاز ساختگی).
    """
    bank = synthetic_case_bank(seed=seed, per_engine=per_engine)
    results: list[EngineMetrics] = []

    for engine, cases in bank.items():
        predictor = predictors.get(engine)
        if not cases or predictor is None:
            reason = (
                "پیش‌بینی‌کننده آفلاین برای این انجین ثبت نشده است."
                if cases and predictor is None
                else ""
            )
            metrics = EngineMetrics(
                engine=engine,
                status=STATUS_UNVERIFIED,
                sample_size=len(cases),
                ground_truth_source="synthetic-labeled" if cases else "",
                unverified_reason_fa=reason
                or "داده مرجع معتبر برای این انجین در دسترس نیست.",
            )
            results.append(metrics)
            continue

        predictions: list[dict[str, Any]] = []
        errors: list[str] = []
        for case in cases:
            try:
                predictions.append(predictor(case))
            except Exception as exc:  # noqa: BLE001 — یک خطا کل ارزیابی را متوقف نمی‌کند
                errors.append(f"{case.case_id}: {type(exc).__name__}: {exc}")
                predictions.append({"predicted_positive": False, "evidence_complete": False})

        metrics = compute_metrics(engine, cases, predictions, ground_truth_source="synthetic-labeled")
        if errors:
            metrics.notes_fa = (metrics.notes_fa + [f"{len(errors)} خطا در اجرای پیش‌بینی‌کننده ثبت شد."])[:20]
        results.append(metrics)

    verified = [m for m in results if m.status != STATUS_UNVERIFIED]
    return {
        "harness_version": HARNESS_VERSION,
        "generated_at": datetime.now(UTC).isoformat(),
        "seed": seed,
        "per_engine_cases": per_engine,
        "engine_count": len(results),
        "verified_engine_count": len(verified),
        "unverified_engine_count": len(results) - len(verified),
        "total_cases": sum(m.sample_size for m in results),
        "results": [m.to_dict() for m in results],
        "policy_fa": (
            "هیچ درصد موفقیت یا امتیاز دقت ساختگی تولید نشد. انجین‌های فاقد داده مرجع "
            "با وضعیت UNVERIFIED ثبت شده‌اند."
        ),
    }
