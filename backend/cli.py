"""
خط فرمان ShadowScanner — قبل از این patch تنها راه استفاده API و داشبورد بود.

همه فرمان‌ها از طریق HTTP با API محلی صحبت می‌کنند (بدون اتصال مستقیم به دیتابیس).

    shadowscanner serve
    shadowscanner targets add --name shop --url https://shop.example.com
    shadowscanner scan types
    shadowscanner scan start TARGET_ID --profile lab-active --authorized-by tester --type full
    shadowscanner scan watch SCAN_ID
    shadowscanner scan cancel SCAN_ID
    shadowscanner findings --severity high
    shadowscanner report SCAN_ID --format sarif --out report.sarif.json
    shadowscanner diff SCAN_ID
    shadowscanner source start /path/to/project --authorized-by tester
    shadowscanner ask "یافته‌های بحرانی چیست؟"

تنظیمات محیط: SHADOWSCAN_API (پیش‌فرض http://127.0.0.1:8000)، SHADOWSCAN_API_KEY
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_API = os.environ.get("SHADOWSCAN_API", "http://127.0.0.1:8000")


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


def request(method: str, path: str, body: dict | None = None, api: str = DEFAULT_API, api_key: str | None = None, raw: bool = False):
    """درخواست HTTP ساده با urllib (بدون وابستگی)."""
    url = api.rstrip("/") + path
    data = None
    headers = {"Accept": "application/json"}

    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    if api_key:
        headers["X-API-Key"] = api_key

    req = urllib.request.Request(url, data=data, method=method, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            payload = response.read()
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", "replace")
        try:
            detail = json.loads(text).get("detail", text)
        except Exception:
            detail = text
        raise ApiError(exc.code, str(detail)) from exc
    except urllib.error.URLError as exc:
        raise ApiError(0, f"cannot reach {url}: {exc.reason}") from exc

    if raw:
        return payload

    text = payload.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except Exception:
        return text


def _print(data: Any) -> None:
    if isinstance(data, (dict, list)):
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(data)


def _table(rows: list[dict], columns: list[str]) -> None:
    if not rows:
        print("(empty)")
        return
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in columns}
    print("  ".join(c.ljust(widths[c]) for c in columns))
    for row in rows:
        print("  ".join(str(row.get(c, ""))[: widths[c]].ljust(widths[c]) for c in columns))


def cmd_serve(args, api, key) -> int:
    import uvicorn

    uvicorn.run("main:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def cmd_targets(args, api, key) -> int:
    if args.action == "list":
        rows = request("GET", "/api/targets/", api=api, api_key=key)
        _table([{"id": r["id"][:8], "name": r["name"], "base_url": r["base_url"]} for r in rows], ["id", "name", "base_url"])
    elif args.action == "add":
        _print(request("POST", "/api/targets/", {"name": args.name, "base_url": args.url}, api, key))
    elif args.action == "remove":
        _print(request("DELETE", f"/api/targets/{args.target_id}", api=api, api_key=key))
    return 0


def cmd_scan(args, api, key) -> int:
    action = args.action

    if action == "types":
        _print(request("GET", "/api/scans/types", api=api, api_key=key))
        return 0

    if action == "start":
        if not args.authorized_by:
            print("--authorized-by is required (engagement safeguard)", file=sys.stderr)
            return 2
        body = {
            "target_id": args.target_id,
            "scan_type": args.type,
            "authorized_by": args.authorized_by,
            "confirmed": True,
            "config": {"profile": args.profile},
        }
        if args.auth_config_id:
            body["auth_config_id"] = args.auth_config_id
        scan = request("POST", "/api/scans/start", body, api, key)
        _print({"id": scan["id"], "status": scan["status"], "type": scan["scan_type"]})

        if args.watch:
            return _watch(scan["id"], api, key)
        return 0

    if action == "list":
        rows = request("GET", "/api/scans/", api=api, api_key=key)
        _table([{"id": r["id"][:8], "type": r["scan_type"], "status": r["status"], "target": r["target_id"][:8]} for r in rows], ["id", "type", "status", "target"])
        return 0

    if action == "get":
        _print(request("GET", f"/api/scans/{args.scan_id}", api=api, api_key=key))
        return 0

    if action == "cancel":
        _print(request("DELETE", f"/api/scans/{args.scan_id}", api=api, api_key=key))
        return 0

    if action == "watch":
        return _watch(args.scan_id, api, key)

    return 1


def _watch(scan_id: str, api: str, key: str | None) -> int:
    last = None
    while True:
        scan = request("GET", f"/api/scans/{scan_id}", api=api, api_key=key)
        line = f"{scan['status']}"
        if line != last:
            print(line)
            last = line
        if scan["status"] in ("completed", "failed", "cancelled"):
            return 0 if scan["status"] == "completed" else 1
        time.sleep(1)


def cmd_findings(args, api, key) -> int:
    path = "/api/triage/"
    rows = request("GET", path, api=api, api_key=key)
    items = rows if isinstance(rows, list) else rows.get("items", rows.get("findings", []))
    if args.severity:
        items = [r for r in items if r.get("severity") == args.severity]
    if args.status:
        items = [r for r in items if r.get("status", r.get("triage_status")) == args.status]
    _table([{"id": str(r.get("id", r.get("finding_id")))[:8], "sev": r.get("severity"), "cat": r.get("category"), "title": r.get("title")} for r in items], ["id", "sev", "cat", "title"])
    return 0


def cmd_report(args, api, key) -> int:
    report = request("POST", f"/api/reports/{args.scan_id}?format={args.format}", {}, api, key)
    content = request("GET", report["download_url"], api=api, api_key=key, raw=True)
    if args.out:
        with open(args.out, "wb") as handle:
            handle.write(content)
        print(f"wrote {args.out} ({len(content)} bytes)")
    else:
        sys.stdout.write(content.decode("utf-8", "replace"))
    return 0


def cmd_diff(args, api, key) -> int:
    _print(request("GET", f"/api/fingerprints/scans/{args.scan_id}/diff", api=api, api_key=key))
    return 0


def cmd_source(args, api, key) -> int:
    if args.action == "start":
        if not args.authorized_by:
            print("--authorized-by is required (engagement safeguard)", file=sys.stderr)
            return 2
        _print(request("POST", "/api/source-scans/start", {"path": args.path, "authorized_by": args.authorized_by, "confirmed": True}, api, key))
    else:
        _print(request("GET", "/api/source-scans/", api=api, api_key=key))
    return 0


def cmd_ask(args, api, key) -> int:
    answer = request("POST", "/api/assistant/ask", {"question": args.question}, api, key)
    print(answer.get("text", "") if isinstance(answer, dict) else answer)
    for item in (answer.get("items") or []) if isinstance(answer, dict) else []:
        print(f"  • [{item.get('severity')}] {item.get('title')} ({item.get('location')})")
    return 0


def cmd_auth(args, api, key) -> int:
    if args.action == "list":
        _print(request("GET", "/api/auth-configs/", api=api, api_key=key))
    elif args.action == "add":
        _print(request("POST", "/api/auth-configs/", vars(args) | {"config": None}, api, key))
    elif args.action == "test":
        _print(request("POST", f"/api/auth-configs/{args.config_id}/test", {}, api, key))
    return 0


def cmd_reports(args, api, key) -> int:
    """Read-only inspection of the configured local report store."""
    import asyncio
    from sqlalchemy import select, func
    from sqlalchemy.ext.asyncio import create_async_engine
    from config import get_settings
    from core.report_storage import inspect_reports, reports_root
    from models.schemas import Report, ReportCleanupJob

    async def read_only():
        engine = create_async_engine(get_settings().database_url)
        try:
            async with engine.connect() as conn:
                status = ReportCleanupJob.status
                jobs = dict((await conn.execute(select(status, func.count()).group_by(status))).all())
                if args.operation == "cleanup-status":
                    return {"jobs": jobs, "dry_run": True}
                paths = (await conn.execute(select(Report.file_path))).scalars().all()
                return inspect_reports(reports_root(), paths, jobs)
        finally:
            await engine.dispose()

    try:
        result = asyncio.run(read_only())
    except Exception as error:
        print(f"Report inspection unavailable ({type(error).__name__})", file=sys.stderr)
        return 1
    if args.json:
        _print(result)
    else:
        for name, value in result.items():
            print(name, value)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="shadowscanner", description="ShadowScanner CLI")
    parser.add_argument("--api", default=DEFAULT_API, help="API base URL")
    parser.add_argument("--api-key", default=os.environ.get("SHADOWSCAN_API_KEY"), help="API key (or SHADOWSCAN_API_KEY)")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the API + dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true")
    serve.set_defaults(func=cmd_serve)

    targets = sub.add_parser("targets", help="manage targets")
    targets.add_argument("action", choices=["list", "add", "remove"])
    targets.add_argument("--target-id")
    targets.add_argument("--name")
    targets.add_argument("--url")
    targets.set_defaults(func=cmd_targets)

    scan = sub.add_parser("scan", help="manage web scans")
    scan.add_argument("action", choices=["types", "start", "list", "get", "cancel", "watch"])
    scan.add_argument("--target-id")
    scan.add_argument("--scan-id")
    scan.add_argument("--type", default="full")
    scan.add_argument("--profile", default="safe")
    scan.add_argument("--authorized-by")
    scan.add_argument("--auth-config-id")
    scan.add_argument("--watch", action="store_true")
    scan.set_defaults(func=cmd_scan)

    findings = sub.add_parser("findings", help="list triage inbox")
    findings.add_argument("--severity")
    findings.add_argument("--status")
    findings.set_defaults(func=cmd_findings)

    reports = sub.add_parser("reports", help="read-only local report checks")
    reports.add_argument("operation", choices=["inspect-orphans", "cleanup-status"])
    reports.add_argument("--json", action="store_true")
    reports.set_defaults(func=cmd_reports)

    report = sub.add_parser("report", help="generate a report")
    report.add_argument("scan_id")
    report.add_argument("--format", default="html", choices=["html", "json", "csv", "sarif"])
    report.add_argument("--out")
    report.set_defaults(func=cmd_report)

    diff = sub.add_parser("diff", help="new/recurring/resolved vs previous scan")
    diff.add_argument("scan_id")
    diff.set_defaults(func=cmd_diff)

    source = sub.add_parser("source", help="source scans")
    source.add_argument("action", choices=["start", "list"])
    source.add_argument("--path")
    source.add_argument("--authorized-by")
    source.set_defaults(func=cmd_source)

    ask = sub.add_parser("ask", help="ask the assistant")
    ask.add_argument("question")
    ask.set_defaults(func=cmd_ask)

    auth = sub.add_parser("auth", help="auth configs")
    auth.add_argument("action", choices=["list", "add", "test"])
    auth.add_argument("--config-id")
    auth.add_argument("--target-id")
    auth.add_argument("--type", dest="auth_type", default="cookie")
    auth.add_argument("--username")
    auth.add_argument("--password")
    auth.add_argument("--login-url")
    auth.set_defaults(func=cmd_auth)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return int(args.func(args, args.api, args.api_key))
    except ApiError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
