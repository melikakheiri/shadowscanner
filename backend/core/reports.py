"""
موتور گزارش — قبل از این patch مدل Report وجود داشت ولی هیچ گزارش‌سازی نبود.

چهار خروجی: HTML (فارسی/RTL، بدون CDN)، JSON، CSV (سازگار با Excel) و
SARIF 2.1.0 برای اسکن سورس (قابل آپلود به GitHub Security Tab).

همه توابع خالص‌اند (بدون دیتابیس) و ورودی‌شان dict است.
"""

from __future__ import annotations

from core.secure_logging import redact_record

from pathlib import Path
from uuid import UUID
import csv
import html
import io
import json
from datetime import UTC, datetime

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "warning", "info": "note"}
REPORT_FORMATS = ("html", "json", "csv", "sarif")
TOOL_VERSION = "1.1.1"


def _as_dict(finding) -> dict:
    if isinstance(finding, dict):
        return finding
    data = {k: getattr(finding, k, None) for k in (
        "id", "title", "description", "severity", "confidence", "category", "cwe_id",
        "cvss_score", "cvss_vector", "impact", "remediation", "location", "parameter",
        "http_method", "evidence_summary", "risk_score", "created_at",
    )}
    data["id"] = str(data["id"]) if data.get("id") else None
    data["created_at"] = data["created_at"].isoformat() if isinstance(data["created_at"], datetime) else data["created_at"]
    data["evidences"] = [
        {
            "type": getattr(ev, "ev_type", None),
            "title": getattr(ev, "title", None),
            "request_data": getattr(ev, "request_data", None),
            "response_data": getattr(ev, "response_data", None),
            "payload": getattr(ev, "payload", None),
        }
        for ev in (getattr(finding, "evidences", None) or [])
    ]
    return data


def report_summary(scan: dict, findings: list) -> dict:
    findings = redact_record(findings)
    by_severity: dict[str, int] = {}
    by_category: dict[str, int] = {}

    for finding in findings:
        sev = str(finding.get("severity") or "info").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1
        cat = str(finding.get("category") or "")
        by_category[cat] = by_category.get(cat, 0) + 1

    config = scan.get("config") if isinstance(scan.get("config"), dict) else {}
    source_summary = redact_record(config.get("source")) if isinstance(config, dict) else None
    completion: dict = {}
    if isinstance(source_summary, dict):
        completion = {
            key: source_summary[key]
            for key in (
                "status",
                "files_discovered",
                "files_scanned",
                "files_failed",
                "skipped_files",
                "timeouts",
                "parse_errors",
                "decode_errors",
                "long_lines_chunked",
                "findings",
                "duration_ms",
            )
            if key in source_summary
        }

    duration_seconds = None
    started_at = scan.get("started_at")
    completed_at = scan.get("completed_at")
    try:
        if started_at is not None and completed_at is not None:
            duration_seconds = round((completed_at - started_at).total_seconds(), 3)
    except Exception:
        duration_seconds = None

    return {
        "scan_id": str(scan.get("id")),
        "target_id": str(scan.get("target_id")),
        "scan_type": scan.get("scan_type"),
        "status": scan.get("status"),
        "total": len(findings),
        "by_severity": by_severity,
        "by_category": by_category,
        "completion": completion,
        "duration_seconds": duration_seconds,
        "generated_at": datetime.now(UTC).isoformat(),
    }


def _sorted(findings: list) -> list:
    return sorted(redact_record(findings), key=lambda f: (SEVERITY_ORDER.get(str(f.get("severity") or "info"), 9), -(f.get("risk_score") or 0)))


def render_json(scan: dict, findings: list) -> str:
    payload = {
        "tool": {"name": "ShadowScanner", "version": TOOL_VERSION},
        "summary": report_summary(scan, findings),
        "scan": _stringify(redact_record(scan)),
        "findings": [_stringify(f) for f in _sorted(findings)],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def _stringify(value):
    """UUID/datetime را به رشته تبدیل می‌کند (بازگشتی)."""
    if isinstance(value, dict):
        return {k: _stringify(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_stringify(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "hex") and len(str(value)) == 36:
        return str(value)
    return value


def render_csv(findings: list) -> str:
    columns = ["severity", "confidence", "validation", "scan_id", "created_at", "analyzer_version", "category", "cwe_id", "title", "location", "parameter", "http_method", "risk_score", "description", "remediation"]
    buffer = io.StringIO()
    writer = csv.writer(buffer, quoting=csv.QUOTE_ALL)
    writer.writerow(columns)

    for finding in _sorted(findings):
        writer.writerow([_csv_safe(finding.get(col)) for col in columns])

    # BOM برای نمایش درست فارسی در Excel
    return "\ufeff" + buffer.getvalue()


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    # جلوگیری از تزریق فرمول Excel
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def render_html(scan: dict, findings: list) -> str:
    summary = report_summary(scan, findings)
    e = html.escape
    completion = summary.get("completion") or {}
    completion_html = ""
    if completion:
        completion_html = (
            f"<div class='sub'>وضعیت تکمیل: {e(str(completion.get('status')))} · "
            f"اسکن‌شده: {e(str(completion.get('files_scanned')))} · ناموفق: {e(str(completion.get('files_failed')))} · "
            f"ردشده: {e(str(completion.get('skipped_files')))}</div>"
        )
    rows = []
    details = []

    for index, finding in enumerate(_sorted(findings), start=1):
        sev = str(finding.get("severity") or "info")
        rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f"<td><span class='sev sev-{e(sev)}'>{e(sev)}</span></td>"
            f"<td>{e(finding.get('category') or '')}</td>"
            f"<td>{e(finding.get('cwe_id') or '')}</td>"
            f"<td>{e(finding.get('title') or '')}</td>"
            f"<td class='mono'>{e(finding.get('location') or '')}</td>"
            "</tr>"
        )

        evidences = []
        for ev in finding.get("evidences") or []:
            body = ev.get("response_data") or ev.get("request_data") or ev.get("payload") or ""
            evidences.append(
                f"<div class='ev'><div class='ev-title'>{e(ev.get('type') or '')} — {e(ev.get('title') or '')}</div>"
                f"<pre>{e(str(body)[:4000])}</pre></div>"
            )

        details.append(
            f"<section class='finding sev-border-{e(sev)}'>"
            f"<h3>{index}. {e(finding.get('title') or '')}</h3>"
            f"<div class='meta'><span class='sev sev-{e(sev)}'>{e(sev)}</span> "
            f"<span>{e(finding.get('confidence') or '')}</span> <span>{e(finding.get('cwe_id') or '')}</span> "
            f"<span class='mono'>{e(finding.get('location') or '')}</span></div>"
            f"<p>وضعیت بررسی: {e(finding.get('validation') or 'uncertain')} · "
            f"زمان ثبت: {e(str(finding.get('created_at') or '—'))} · "
            f"نسخه تحلیلگر: {e(str(finding.get('analyzer_version') or 'ثبت نشده'))}</p>"
            f"<p>{e(finding.get('description') or '')}</p>"
            + (f"<p><strong>Impact:</strong> {e(finding.get('impact'))}</p>" if finding.get("impact") else "")
            + (f"<p><strong>Remediation:</strong> {e(finding.get('remediation'))}</p>" if finding.get("remediation") else "")
            + "".join(evidences)
            + "</section>"
        )

    sev_cards = "".join(
        f"<div class='card sev-{e(sev)}'><div class='n'>{summary['by_severity'][sev]}</div><div class='l'>{e(sev)}</div></div>"
        for sev in ("critical", "high", "medium", "low", "info")
        if sev in summary["by_severity"]
    )

    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><title>گزارش ShadowScanner — {e(str(scan.get('id')))}</title>
<style>
body{{font-family:'Vazirmatn','Segoe UI',Tahoma,sans-serif;background:#f4f1ea;color:#1d2129;margin:0;padding:32px;line-height:1.7}}
.wrap{{max-width:1100px;margin:0 auto}} h1{{font-size:22px;margin:0 0 4px}} .sub{{color:#6a7080;font-size:13px}}
.cards{{display:flex;gap:12px;margin:20px 0}} .card{{background:#fff;border:1px solid #ddd5c3;border-radius:10px;padding:12px 18px;min-width:100px}}
.n{{font-size:24px;font-weight:800}} .l{{font-size:12px;color:#6a7080}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #ddd5c3;border-radius:10px;overflow:hidden;font-size:13px}}
th,td{{padding:8px 10px;border-bottom:1px solid #eee6d6;text-align:right;vertical-align:top}} th{{background:#ebe5d6}}
.sev{{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11px;font-weight:700}}
.sev-critical{{background:#f6d0dc;color:#9f1239}} .sev-high{{background:#f8d9c9;color:#b3261e}} .sev-medium{{background:#f7e8cc;color:#b06f12}}
.sev-low{{background:#e3ecf7;color:#35577f}} .sev-info{{background:#e6e2d8;color:#5f6673}}
.finding{{background:#fff;border:1px solid #ddd5c3;border-right-width:5px;border-radius:10px;padding:14px 18px;margin:14px 0}}
.sev-border-critical{{border-right-color:#9f1239}} .sev-border-high{{border-right-color:#b3261e}} .sev-border-medium{{border-right-color:#b06f12}}
.sev-border-low{{border-right-color:#35577f}} .sev-border-info{{border-right-color:#8a8f99}}
h3{{margin:0 0 6px;font-size:15px}} .meta{{font-size:12px;color:#5f6673;margin-bottom:8px}}
.ev{{background:#f4f1ea;border-radius:8px;padding:8px 12px;margin:8px 0}} .ev-title{{font-size:12px;color:#5f6673}}
.mono,pre{{font-family:Consolas,'Courier New',monospace;direction:ltr;text-align:left;font-size:12px;white-space:pre-wrap;word-break:break-all}}
</style></head><body><div class='wrap'>
<h1>گزارش اسکن ShadowScanner</h1>
<div class='sub'>نوع: {e(str(scan.get('scan_type')))} · وضعیت: {e(str(scan.get('status')))} · تولید: {e(summary['generated_at'])} · شناسه اسکن: <span class='mono'>{e(str(scan.get('id')))}</span></div>{completion_html}
<div class='cards'>{sev_cards}<div class='card'><div class='n'>{summary['total']}</div><div class='l'>کل یافته‌ها</div></div></div>
<h2>فهرست یافته‌ها</h2>
<table><thead><tr><th>#</th><th>شدت</th><th>دسته</th><th>CWE</th><th>عنوان</th><th>محل</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan=6>یافته‌ای ثبت نشده است.</td></tr>'}</tbody></table>
<h2>جزئیات</h2>{''.join(details)}
<p class='sub'>این گزارش توسط ShadowScanner {TOOL_VERSION} تولید شده است. PoCها فقط متن بازتولید هستند و اجرا نشده‌اند.</p>
</div></body></html>"""


def render_sarif(scan: dict, findings: list, root: str = "") -> dict:
    """SARIF 2.1.0 برای اسکن سورس؛ محل یافته «path:line» به artifactLocation/region تبدیل می‌شود."""
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for finding in _sorted(findings):
        rule_id = str(finding.get("cwe_id") or finding.get("category") or "unknown")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.lower().replace("-", "_"),
                "shortDescription": {"text": str(finding.get("title") or rule_id)[:80]},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(str(finding.get("severity") or "info"), "note")},
            }

        location = str(finding.get("location") or "")
        path, line = _split_location(location)
        uri = _relative_uri(path, root)

        region: dict = {}
        if line:
            region = {"startLine": line}

        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(str(finding.get("severity") or "info"), "note"),
                "message": {"text": str(finding.get("title") or "")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            **({"region": region} if region else {}),
                        }
                    }
                ],
                "partialFingerprints": {"shadowscanner/v1": _partial_fingerprint(finding)},
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ShadowScanner",
                        "version": TOOL_VERSION,
                        "informationUri": "https://github.com/melikakheiri/shadowscanner",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {"scanId": str(scan.get("id")), "scanType": scan.get("scan_type")},
                    }
                ],
                "results": results,
            }
        ],
    }


def _split_location(location: str):
    if ":" in location:
        path, _, tail = location.rpartition(":")
        if tail.isdigit():
            return path, int(tail)
    return location, None


def _relative_uri(path: str, root: str) -> str:
    normalized = path.replace("\\", "/")
    root_norm = (root or "").replace("\\", "/").rstrip("/")

    if root_norm and normalized.startswith(root_norm):
        normalized = normalized[len(root_norm):].lstrip("/")

    return normalized


def _partial_fingerprint(finding: dict) -> str:
    import hashlib

    raw = "|".join(
        (
            str(finding.get("category") or ""),
            str(finding.get("cwe_id") or ""),
            _relative_uri(str(finding.get("location") or ""), ""),
        )
    )
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def report_filename(scan_id: str, fmt: str) -> str:
    return f"scan_{str(scan_id)[:8]}.{ 'sarif.json' if fmt == 'sarif' else fmt }"


def build_report_relative_path(scan_id, report_id, extension: str) -> str:
    if extension not in {"html", "csv", "json", "sarif.json"}:
        raise ValueError("Invalid report format")
    return f"{UUID(str(scan_id))}/{UUID(str(report_id))}.{extension}"


def safe_report_path(root, stored_path) -> Path:
    base = Path(root).resolve()
    path = Path(stored_path)
    if ".." in path.parts or not path.name:
        raise ValueError("Invalid report path")
    if not path.is_absolute():
        if path.parts[0] == "reports":
            path = Path(*path.parts[1:])
        path = base / path
    if not path.is_relative_to(base) or path == base:
        raise ValueError("Report outside storage")
    current = base
    for part in path.relative_to(base).parts:
        current /= part
        if current.is_symlink() or getattr(current, "is_junction", lambda: False)():
            raise ValueError("Linked report path")
    if not path.resolve().is_relative_to(base):
        raise ValueError("Report outside storage")
    return path
