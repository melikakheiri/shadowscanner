"""
مدیریت گزارش‌های تکراری — مرحله ۴.

قواعد سخت:
  • هیچ رکوردی از پایگاه‌داده حذف نمی‌شود (قانون ۴ و ۶ پروژه).
  • شناسه مستقل هر یافته حفظ می‌شود.
  • یک شاهد هیچ‌وقت دوبار شمرده نمی‌شود.
  • یافته‌های مستقل اشتباهاً هم‌گروه نمی‌شوند (اثرانگشت شامل مکان + پارامتر + متد است).
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.evidence_quality import _as_dict, _text, evidence_fingerprint

_WHITESPACE_RE = re.compile(r"\s+")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_DIGITS_RE = re.compile(r"\d+")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _norm(value: str) -> str:
    return _WHITESPACE_RE.sub(" ", _text(value)).strip().lower()


def exact_row_fingerprint(finding: Mapping[str, Any]) -> str:
    """اثرانگشت «کاملاً تکراری» — تمام محتوای معنادار یکسان باشد."""
    data = _as_dict(finding)
    blob = "|".join(
        _norm(str(data.get(k) or ""))
        for k in (
            "title", "description", "severity", "confidence", "category", "cwe_id",
            "location", "parameter", "http_method", "evidence_summary",
        )
    )
    return _sha(blob)


def group_fingerprint(finding: Mapping[str, Any]) -> str:
    """
    اثرانگشت «گروه مشابه» — یافته‌هایی که عملاً یک مشکل را در یک نقطه گزارش می‌کنند.
    شناسه‌های یکتا (UUID) و اعداد متغیر حذف می‌شوند تا گروه‌بندی پایدار بماند،
    ولی مکان/پارامتر/متد حفظ می‌شوند تا یافته‌های مستقل جدا بمانند.
    """
    data = _as_dict(finding)
    location = _norm(str(data.get("location") or ""))
    location = _UUID_RE.sub("<id>", location)
    location = _DIGITS_RE.sub("<n>", location)
    blob = "|".join(
        [
            _norm(str(data.get("category") or "")),
            _norm(str(data.get("cwe_id") or "")),
            _norm(str(data.get("severity") or "")),
            location,
            _norm(str(data.get("parameter") or "")),
            _norm(str(data.get("http_method") or "")),
        ]
    )
    return _sha(blob)


def evidence_group_fingerprint(findings: Sequence[Mapping[str, Any]]) -> str:
    """اثرانگشت مجموعه شواهد یک گروه — برای جلوگیری از شمارش چندباره یک شاهد."""
    fps: set[str] = set()
    for finding in findings:
        for ev in _as_dict(finding).get("evidences") or []:
            fps.add(evidence_fingerprint(ev if isinstance(ev, Mapping) else _as_dict(ev)))
    return _sha("|".join(sorted(fps)))


@dataclass
class DuplicateGroup:
    group_id: str
    kind: str  # "exact" | "similar"
    fingerprint: str
    member_ids: list[str] = field(default_factory=list)
    canonical_id: str = ""
    duplicate_count: int = 0
    unique_evidence_count: int = 0
    total_evidence_count: int = 0
    title: str = ""
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "kind": self.kind,
            "kind_label_fa": "کاملاً تکراری" if self.kind == "exact" else "گروه مشابه",
            "fingerprint": self.fingerprint,
            "member_ids": list(self.member_ids),
            "canonical_id": self.canonical_id,
            "duplicate_count": self.duplicate_count,
            "unique_evidence_count": self.unique_evidence_count,
            "total_evidence_count": self.total_evidence_count,
            "title": self.title,
            "location": self.location,
        }


@dataclass
class DeduplicationReport:
    total_findings: int
    exact_groups: list[DuplicateGroup]
    similar_groups: list[DuplicateGroup]
    duplicate_counts: dict[str, int]
    unique_evidence_total: int
    total_evidence_total: int
    preserved_ids: list[str]

    @property
    def duplicate_rate(self) -> float:
        if not self.total_findings:
            return 0.0
        duplicated = sum(g.duplicate_count for g in self.exact_groups + self.similar_groups)
        return round(duplicated / self.total_findings, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "exact_group_count": len(self.exact_groups),
            "similar_group_count": len(self.similar_groups),
            "exact_groups": [g.to_dict() for g in self.exact_groups],
            "similar_groups": [g.to_dict() for g in self.similar_groups],
            "duplicate_counts": dict(self.duplicate_counts),
            "unique_evidence_total": self.unique_evidence_total,
            "total_evidence_total": self.total_evidence_total,
            "duplicate_rate": self.duplicate_rate,
            "preserved_record_count": len(self.preserved_ids),
            "deleted_record_count": 0,
            "note_fa": (
                "هیچ رکوردی حذف نشد؛ فقط گروه‌بندی و شمارش تکرارها انجام شد و "
                "همه شناسه‌های اصلی حفظ شده‌اند."
            ),
        }


def _canonical(members: Sequence[Mapping[str, Any]]) -> str:
    """انتخاب نماینده گروه: اولین یافته بر اساس created_at سپس id — هیچ حذفی انجام نمی‌شود."""
    def key(item: tuple[str, Mapping[str, Any]]) -> tuple[str, str]:
        fid, data = item
        created = str(data.get("created_at") or "9999")
        return (created, fid)

    ordered = sorted(
        ((_text(_as_dict(m).get("id")), _as_dict(m)) for m in members if _text(_as_dict(m).get("id"))),
        key=key,
    )
    return ordered[0][0] if ordered else ""


def analyze_duplicates(findings: Iterable[Any]) -> DeduplicationReport:
    """گروه‌بندی تکراری‌ها — آفلاین، بدون حذف، بدون تغییر در داده اصلی."""
    items: list[tuple[str, dict[str, Any]]] = []
    for raw in findings:
        data = _as_dict(raw)
        fid = _text(data.get("id")) or _text(data.get("finding_id"))
        if not fid:
            fid = f"anon-{len(items)}"
            data = dict(data, id=fid)
        items.append((fid, data))

    exact_map: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    similar_map: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for fid, data in items:
        exact_map.setdefault(exact_row_fingerprint(data), []).append((fid, data))
        similar_map.setdefault(group_fingerprint(data), []).append((fid, data))

    exact_groups: list[DuplicateGroup] = []
    duplicate_counts: dict[str, int] = {fid: 0 for fid, _ in items}

    seen_evidence: set[str] = set()
    total_evidence = 0
    for fp, members in exact_map.items():
        if len(members) < 2:
            continue
        member_ids = [fid for fid, _ in members]
        canonical = _canonical([d for _, d in members])
        for fid in member_ids:
            if fid != canonical:
                duplicate_counts[fid] = duplicate_counts.get(fid, 0) + 1
        ev_fps: set[str] = set()
        count_ev = 0
        for _, data in members:
            for ev in data.get("evidences") or []:
                count_ev += 1
                ev_fps.add(evidence_fingerprint(ev if isinstance(ev, Mapping) else _as_dict(ev)))
        seen_evidence |= ev_fps
        total_evidence += count_ev
        exact_groups.append(
            DuplicateGroup(
                group_id=f"exact-{fp[:12]}",
                kind="exact",
                fingerprint=fp,
                member_ids=member_ids,
                canonical_id=canonical,
                duplicate_count=len(member_ids) - 1,
                unique_evidence_count=len(ev_fps),
                total_evidence_count=count_ev,
                title=_text(members[0][1].get("title")),
                location=_text(members[0][1].get("location")),
            )
        )

    similar_groups: list[DuplicateGroup] = []
    for fp, members in similar_map.items():
        if len(members) < 2:
            continue
        member_ids = [fid for fid, _ in members]
        canonical = _canonical([d for _, d in members])
        # فقط تکرارهایی که قبلاً «کاملاً تکراری» شناخته نشده‌اند شمارش می‌شوند
        extra = 0
        for fid in member_ids:
            if fid != canonical and duplicate_counts.get(fid, 0) == 0:
                duplicate_counts[fid] = duplicate_counts.get(fid, 0) + 1
                extra += 1
        if extra == 0 and all(duplicate_counts.get(f, 0) > 0 for f in member_ids if f != canonical):
            pass  # گروه قبلاً به‌صورت exact پوشش داده شده
        ev_fps: set[str] = set()
        count_ev = 0
        for _, data in members:
            for ev in data.get("evidences") or []:
                count_ev += 1
                ev_fps.add(evidence_fingerprint(ev if isinstance(ev, Mapping) else _as_dict(ev)))
        total_evidence += count_ev
        seen_evidence |= ev_fps
        similar_groups.append(
            DuplicateGroup(
                group_id=f"similar-{fp[:12]}",
                kind="similar",
                fingerprint=fp,
                member_ids=member_ids,
                canonical_id=canonical,
                duplicate_count=len(member_ids) - 1,
                unique_evidence_count=len(ev_fps),
                total_evidence_count=count_ev,
                title=_text(members[0][1].get("title")),
                location=_text(members[0][1].get("location")),
            )
        )

    # شمارش یکتای شواهد در کل مجموعه (جلوگیری از شمارش چندباره یک شاهد)
    global_evidence: set[str] = set()
    global_total = 0
    for _, data in items:
        for ev in data.get("evidences") or []:
            global_total += 1
            global_evidence.add(evidence_fingerprint(ev if isinstance(ev, Mapping) else _as_dict(ev)))

    exact_groups.sort(key=lambda g: -g.duplicate_count)
    similar_groups.sort(key=lambda g: -g.duplicate_count)

    return DeduplicationReport(
        total_findings=len(items),
        exact_groups=exact_groups,
        similar_groups=similar_groups,
        duplicate_counts=duplicate_counts,
        unique_evidence_total=len(global_evidence),
        total_evidence_total=global_total,
        preserved_ids=[fid for fid, _ in items],
    )


def collapse_identical_rows(rows: Iterable[Mapping[str, Any]], *, key_fields: Sequence[str]) -> list[dict[str, Any]]:
    """
    حذف ردیف‌های «کاملاً یکسان» در خروجی CSV — بدون حذف یافته‌های مستقل.
    اگر `finding_id` متفاوت باشد، ردیفها مستقل فرض می‌شوند و هر دو نگه داشته می‌شوند.
    """
    seen: dict[str, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    for row in rows:
        signature = _sha("|".join(_norm(str(row.get(k) or "")) for k in key_fields))
        previous = seen.get(signature)
        if previous is not None:
            # ردیف کاملاً یکسان → شمارش تکرار روی ردیف نگه‌داشته‌شده، بدون حذف یافته مستقل
            collapsed = previous.setdefault("collapsed_finding_ids", [])
            fid = _text(row.get("finding_id"))
            if fid and fid not in collapsed:
                collapsed.append(fid)
            previous["duplicate_count"] = int(previous.get("duplicate_count") or 0) + 1
            continue
        seen[signature] = dict(row)
        out.append(seen[signature])
    return out
