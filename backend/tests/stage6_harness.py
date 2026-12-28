"""Shared deterministic 3000-row synthetic harness for Stage 06 Mock/Pyodide tests."""

from __future__ import annotations

import sys
import types
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

BACKEND_DIR = __import__("pathlib").Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# ── Minimal SQLAlchemy/FastAPI shims when real packages are unavailable ──
try:
    import fastapi
    import sqlalchemy
    import pydantic
except ImportError:
    fa = types.ModuleType("fastapi")
    class APIRouter:
        def get(self, *a, **kw): return lambda fn: fn
        def patch(self, *a, **kw): return lambda fn: fn
    class HTTPException(Exception):
        def __init__(self, status_code, detail):
            super().__init__(detail); self.status_code = status_code; self.detail = detail
    fa.APIRouter, fa.Depends, fa.HTTPException = APIRouter, (lambda x: x), HTTPException
    fa.Query = lambda default=None, **kw: default
    fa_resp = types.ModuleType("fastapi.responses")
    class StreamingResponse:
        def __init__(self, content, media_type=None, headers=None):
            self.body_gen, self.media_type, self.headers = self, media_type, headers
            self.content = content
        def __aiter__(self): return self.content.__aiter__()
        async def collect(self):
            return "".join([c async for c in self.body_gen])
    class _SimpleResponse:
        def __init__(self, content=None, *, path=None, media_type=None, filename=None, **kw):
            self.content, self.path, self.media_type, self.filename = content, path or content, media_type, filename
    fa_resp.StreamingResponse = StreamingResponse
    fa_resp.FileResponse = _SimpleResponse
    fa_resp.HTMLResponse = _SimpleResponse
    fa_resp.PlainTextResponse = _SimpleResponse
    fa.responses = fa_resp
    sys.modules["fastapi"], sys.modules["fastapi.responses"] = fa, fa_resp

    py = sys.modules.get("pydantic") or types.ModuleType("pydantic")
    if not hasattr(py, "BaseModel"):
        class BaseModel:
            def __init__(self, **kw):
                for k, v in kw.items(): setattr(self, k, v)
        py.BaseModel = BaseModel
    if not hasattr(py, "Field"):
        py.Field = lambda default=None, **kw: default
    sys.modules["pydantic"] = py

    sa = sys.modules.get("sqlalchemy") or types.ModuleType("sqlalchemy")
    sys.modules["sqlalchemy"] = sa
    if not hasattr(sa, "inspect"): sa.inspect = lambda c: c
    if not hasattr(sa, "text"): sa.text = lambda q: q

    class _Expr:
        def __init__(self, fn): self.fn = fn
        def __call__(self, row): return self.fn(row)
        def label(self, name): return _Label(name, self.fn)
        def asc(self): return _Order(self, True)
        def desc(self): return _Order(self, False)
        def nulls_last(self): return self
        def nulls_first(self): return self
        def like(self, pattern, escape=None):
            return _Expr(lambda r: _like(str(self(r) or ""), pattern, escape))
        def __eq__(self, other): return _Expr(lambda r: self(r) == other)
        def __add__(self, value): return _Expr(lambda r: self(r) + value)
        def __ne__(self, other): return _Expr(lambda r: self(r) != other)

    class _Label(_Expr):
        def __init__(self, name, fn):
            super().__init__(fn); self.name = name

    class _Column(_Expr):
        def __init__(self, name, fn=None):
            super().__init__(fn or (lambda r: r.get(name)))
            self.name = name

    class _Order:
        def __init__(self, expr, asc): self.expr, self.asc = expr, asc
        def nulls_last(self): return self
        def nulls_first(self): return self

    def _like(value: str, pattern: str, escape: str | None = None) -> bool:
        p = str(pattern or "%")
        if escape:
            p = p.replace(escape + "%", "\x00").replace(escape + "_", "\x01")
            p = p.replace(escape, "")
        else:
            p = p.replace("\\%", "\x00").replace("\\_", "\x01")
        p = p.replace("%", ".*").replace("_", ".")
        p = p.replace("\x00", "%").replace("\x01", "_")
        import re
        return re.fullmatch(p, value, flags=re.IGNORECASE | re.DOTALL) is not None

    def _coalesce(*args):
        def compute(row):
            for arg in args:
                value = arg(row) if callable(arg) else arg
                if value is not None:
                    return value
        return _Expr(compute)
    def _lower(a):
        return _Expr(lambda r: str(a(r) or "").lower())
    class _CountExpr(_Expr):
        is_count = True
    def _count():
        return _CountExpr(lambda r: 1)
    sa.func = SimpleNamespace(coalesce=_coalesce, lower=_lower, count=_count)
    sa.and_ = lambda *cs: _Expr(lambda r: all(c(r) for c in cs))
    sa.or_ = lambda *cs: _Expr(lambda r: any(c(r) for c in cs))
    sa.case = lambda mapping, value=None, else_=None: _Expr(
        lambda r: mapping.get(value(r), else_) if value is not None else else_
    )

    class _Subquery:
        def __init__(self, stmt):
            self.stmt = stmt
            self.c = SimpleNamespace(**{
                name: _Column(name, fn) for name, fn in stmt.projected.items()
            })

    class _Select:
        def __init__(self, *columns):
            self.columns = list(columns)
            self.projected = {
                (c.name if hasattr(c, "name") else "col_" + str(i)): (c.fn if isinstance(c, _Expr) else (lambda r, v=c: v))
                for i, c in enumerate(columns)
            }
            self.conds, self.orders, self.source = [], [], None
            self.limit_n, self.offset_n, self.group_keys = None, None, None

        def join(self, *a, **kw): return self  # fixtures are pre-joined
        def outerjoin(self, *a, **kw): return self
        def select_from(self, src): self.source = src; return self
        def where(self, *conds): self.conds.extend(conds); return self
        def order_by(self, *orders): self.orders.extend(orders); return self
        def limit(self, n): self.limit_n = n; return self
        def offset(self, n): self.offset_n = n; return self
        def group_by(self, *keys): self.group_keys = keys; return self
        def execution_options(self, **kw): return self
        def subquery(self): return _Subquery(self)
        def mappings(self): return self

        def evaluate(self, rows):
            base = self.source.stmt.evaluate(rows) if isinstance(self.source, _Subquery) else rows
            filtered = [r for r in base if all(c(r) for c in self.conds)]
            if self.group_keys is not None:
                groups = {}
                for r in filtered:
                    key = tuple(
                        (self.columns[int(k) - 1](r) if isinstance(self.columns[int(k) - 1], _Expr) else r.get(list(r.keys())[int(k) - 1]))
                        if isinstance(k, int) else k(r)
                        for k in self.group_keys
                    )
                    groups[key] = groups.get(key, 0) + 1
                return [tuple(list(k) + [cnt]) for k, cnt in groups.items()]
            if len(self.columns) == 1 and getattr(self.columns[0], "is_count", False):
                return [{list(self.projected.keys())[0]: len(filtered)}]
            for order in reversed(self.orders):
                expr = order.expr if isinstance(order, _Order) else order
                asc = order.asc if isinstance(order, _Order) else True
                non_null = [r for r in filtered if expr(r) is not None]
                nulls = [r for r in filtered if expr(r) is None]
                non_null.sort(key=lambda r: expr(r), reverse=not asc)
                filtered = non_null + nulls
            if self.offset_n: filtered = filtered[self.offset_n:]
            if self.limit_n is not None: filtered = filtered[:self.limit_n]
            return [{name: fn(r) for name, fn in self.projected.items()} for r in filtered]

        def all(self): return self.evaluate(self._rows)
        def __aiter__(self):
            async def gen():
                for row in self.evaluate(self._rows): yield row
            return gen()

    sa.select = lambda *cols: _Select(*cols)
    sa_ext = types.ModuleType("sqlalchemy.ext")
    sa_async = types.ModuleType("sqlalchemy.ext.asyncio")
    sa_async.AsyncSession = type("AsyncSession", (), {})
    sys.modules["sqlalchemy.ext"], sys.modules["sqlalchemy.ext.asyncio"] = sa_ext, sa_async

    if "config" not in sys.modules:
        cfg = types.ModuleType("config")
        cfg.get_settings = lambda: SimpleNamespace(database_url="")
        sys.modules["config"] = cfg
    if "models" not in sys.modules:
        md = types.ModuleType("models")
        mdb = types.ModuleType("models.database")
        mdb.get_session = lambda: None
        msch = types.ModuleType("models.schemas")
        mtri = types.ModuleType("models.triage")
        msch.Finding = type("Finding", (), {})
        mtri.FindingTriage = type("FindingTriage", (), {})
        mtri.DEFAULT_STATUS, mtri.DEFAULT_VALIDATION = "open", "uncertain"
        mtri.MAX_NOTE_LENGTH, mtri.TRIAGE_STATUSES = 10000, ("open", "resolved", "dismissed")
        mtri.TRIAGE_VALIDATIONS = ("validated", "rejected", "uncertain")
        sys.modules["models"], sys.modules["models.database"] = md, mdb
        sys.modules["models.schemas"], sys.modules["models.triage"] = msch, mtri

# Attach SQLAlchemy-like column descriptors for real triage.py expressions.
_IS_SHIM = not hasattr(sys.modules["sqlalchemy"], "__version__")
if _IS_SHIM:
    _sa = sys.modules["sqlalchemy"]
    # Build real _Column via the module's internal class

    class _MappedCol(_Column):
        def __init__(self, name, fn=None):
            super().__init__(name, fn)
            self.name = name
    class _FindingStub:
        id = _MappedCol("finding_id")
        scan_id = _MappedCol("scan_id")
        title = _MappedCol("title")
        severity = _MappedCol("severity")
        confidence = _MappedCol("confidence")
        category = _MappedCol("category")
        cwe_id = _MappedCol("cwe_id")
        location = _MappedCol("location")
        parameter = _MappedCol("parameter")
        risk_score = _MappedCol("risk_score")
        created_at = _MappedCol("created_at")
    class _TriageStub:
        version = _MappedCol("version")
        finding_id = _MappedCol("finding_id")
        status = _MappedCol("status")
        validation = _MappedCol("validation")
        note = _MappedCol("note")
        updated_at = _MappedCol("updated_at")
    sys.modules["models.schemas"].Finding = _FindingStub
    sys.modules["models.triage"].FindingTriage = _TriageStub


class FakeResult:
    def __init__(self, rows): self._rows = rows
    def all(self): return self._rows
    def first(self): return next(iter(self._rows), None)
    def scalars(self): return FakeResult([r[0] for r in self._rows])
    def scalar_one(self):
        first = self._rows[0]
        if isinstance(first, dict): return list(first.values())[0]
        return first[0] if isinstance(first, (tuple, list)) else first
    def mappings(self): return self
    def __aiter__(self):
        async def gen():
            for row in self._rows: yield row
        return gen()


class FakeTriageSession:
    async def stream(self, stmt):
        return await self.execute(stmt)

    def __init__(self, rows):
        self._rows = rows
        self.added = []
    async def execute(self, stmt):
        stmt._rows = self._rows
        return FakeResult(stmt.evaluate(self._rows))
    def add(self, obj): self.added.append(obj)
    async def commit(self): pass
    async def refresh(self, obj): pass
    async def get(self, model, ident): return None


SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("open", "resolved", "dismissed")
VALIDATIONS = ("validated", "rejected", "uncertain")


def make_3000_rows() -> list[dict]:
    """3000 deterministic synthetic joined rows; needle at index 2500 (>500)."""
    base = datetime(2026, 1, 1, tzinfo=UTC)
    rows = []
    for i in range(3000):
        fid = uuid.UUID(int=100000 + i)
        has_triage = (i % 3 != 0)
        triage = None if not has_triage else {
            "status": STATUSES[i % 3],
            "validation": VALIDATIONS[i % 3],
            "note": f"note-{i}",
            "updated_at": base + timedelta(seconds=i // 2 + 5),
        }
        rows.append({
            "finding_id": fid,
            "id": fid,
            "scan_id": uuid.UUID(int=500 + (i % 7)),
            "title": f"Synthetic finding {i}",
            "severity": SEVERITIES[i % 5],
            "confidence": "high",
            "category": "xss" if i % 2 == 0 else "sqli",
            "cwe_id": "CWE-79" if i % 2 == 0 else "CWE-89",
            "location": f"https://lab.test/path/{i}",
            "parameter": "q",
            "risk_score": float(i % 100),
            "created_at": base + timedelta(seconds=i // 2),  # duplicate timestamps
            "status": triage["status"] if triage else None,
            "validation": triage["validation"] if triage else None,
            "note": triage["note"] if triage else None,
            "updated_at": triage["updated_at"] if triage else None,
        })
    # Synthetic needle well beyond the old 500-row limit: Persian + filterable
    needle = rows[2500]
    needle["title"] = "آسیب‌پذیری بحرانی فارسی ۰"
    needle["severity"] = "critical"
    needle["category"] = "persian-needle"
    needle["cwe_id"] = "CWE-9999"
    needle["status"] = "open"
    needle["validation"] = "validated"
    needle["note"] = "needle-note"
    return rows


def get_triage_module():
    """Import the real fixed backend/api/routes/triage.py (with shims if needed)."""
    import importlib.util
    from pathlib import Path
    path = Path(BACKEND_DIR) / "api" / "routes" / "triage.py"
    spec = importlib.util.spec_from_file_location("stage6_triage_route", str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["stage6_triage_route"] = mod
    spec.loader.exec_module(mod)
    return mod


# ── Stage 07: atomic SQL shims for Mock/Pyodide (not real PostgreSQL) ──
if _IS_SHIM:
    import re as _re_shim
    fa.Header = lambda default=None, **kw: default
    sa.exc = SimpleNamespace(IntegrityError=type("IntegrityError", (Exception,), {}))

    sys.modules["sqlalchemy.exc"] = sa.exc

    class _UpdateStmt:
        def __init__(self, table):
            self.table, self.where_conds, self.values_map = table, [], {}
        def where(self, *conds):
            self.where_conds.extend(conds); return self
        def values(self, **kw):
            self.values_map = kw; return self
        def apply(self, sess):
            for row in sess.triages.values():
                if not all(c(vars(row)) for c in self.where_conds):
                    continue
                for k, v in self.values_map.items():
                    if k == "version" and isinstance(v, _Expr):
                        setattr(row, "version", int(row.version or 1) + 1)
                    else:
                        setattr(row, k, v)
                return 1
            return 0

    class _InsertStmt:
        def __init__(self, table):
            self.table, self.values_map, self.conflict = table, {}, None
        def values(self, **kw):
            self.values_map = kw; return self
        def on_conflict_do_nothing(self, **kw):
            self.conflict = ("nothing", {}); return self
        def on_conflict_do_update(self, **kw):
            self.conflict = ("update", kw.get("set_", {})); return self
        def apply(self, sess):
            fid = self.values_map.get("finding_id")
            if fid not in sess.findings:
                raise sa.exc.IntegrityError("foreign_key violation 23503")
            existing = sess.triages.get(fid)
            if existing is None:
                row = SimpleNamespace(**self.values_map)
                sess.triages[fid] = row
                return 1
            if self.conflict and self.conflict[0] == "nothing":
                return 0
            if self.conflict and self.conflict[0] == "update":
                for k, v in self.conflict[1].items():
                    if k == "version" and isinstance(v, _Expr):
                        setattr(existing, "version", int(existing.version or 1) + 1)
                    else:
                        setattr(existing, k, v)
                return 1
            return 0

    sa.update = lambda table: _UpdateStmt(table)
    sa_dialects = sys.modules.get("sqlalchemy.dialects") or types.ModuleType("sqlalchemy.dialects")
    sa_pg = types.ModuleType("sqlalchemy.dialects.postgresql")
    sa_pg.insert = lambda table: _InsertStmt(table)
    sa_dialects.postgresql = sa_pg
    sys.modules["sqlalchemy.dialects"] = sa_dialects
    sys.modules["sqlalchemy.dialects.postgresql"] = sa_pg


class FakeTriageSession7:
    """In-memory AsyncSession double for Stage 7 atomic SQL statements (Mock only)."""

    def __init__(self, findings, triages=None, fail_commit=False):
        self.findings = set(findings)
        self.triages = dict(triages or {})
        self.fail_commit = fail_commit
        self.commits = 0
        self.rollbacks = 0

    async def execute(self, stmt):
        if hasattr(stmt, "apply"):
            res = FakeResult([])
            res.rowcount = stmt.apply(self)
            return res
        rows = [vars(r) for r in self.triages.values()]
        return FakeResult(stmt.evaluate(rows))

    async def stream(self, stmt):
        return await self.execute(stmt)

    async def get(self, model, ident):
        if model.__name__ in ("Finding", "_FindingStub"):
            if ident in self.findings:
                return SimpleNamespace(id=ident, created_at=datetime(2026, 1, 1, tzinfo=UTC))
            return None
        return self.triages.get(ident)

    def add(self, obj): pass
    async def commit(self):
        if self.fail_commit: raise RuntimeError("simulated transaction failure")
        self.commits += 1
    async def rollback(self): self.rollbacks += 1
    async def refresh(self, obj): pass


def get_triage_concurrency_module():
    """Load the real Stage 7 backend/api/routes/triage.py."""
    import importlib.util
    from pathlib import Path
    path = Path(BACKEND_DIR) / "api" / "routes" / "triage.py"
    spec = importlib.util.spec_from_file_location("stage7_triage_route", str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["stage7_triage_route"] = mod
    spec.loader.exec_module(mod)
    return mod


# ── Stage 8 Mock/Pyodide shims for report lifecycle ──
if _IS_SHIM:
    if not hasattr(_Expr, "in_"):
        def _in_(self, values):
            return _Expr(lambda r: self(r) in values)
        _Expr.in_ = _in_

    class _ReportStub:
        id = _MappedCol("id")
        file_path = _MappedCol("file_path")
        scan_id = _MappedCol("scan_id")

    class _ScanStub:
        id = _MappedCol("id")
        target_id = _MappedCol("target_id")

    class _TargetStub:
        id = _MappedCol("id")

    class _ReportCleanupJobStub:
        def __init__(self, **kw):
            for k, v in kw.items():
                setattr(self, k, v)
        id = _MappedCol("id")
        report_id = _MappedCol("report_id")
        relative_path = _MappedCol("relative_path")
        status = _MappedCol("status")
        attempts = _MappedCol("attempts")
        max_attempts = _MappedCol("max_attempts")
        next_retry_at = _MappedCol("next_retry_at")
        created_at = _MappedCol("created_at")
        updated_at = _MappedCol("updated_at")
        completed_at = _MappedCol("completed_at")
        last_error = _MappedCol("last_error")
        locked_at = _MappedCol("locked_at")
        locked_by = _MappedCol("locked_by")

    _sch = sys.modules["models.schemas"]
    _sch.Report, _sch.Scan, _sch.Target, _sch.ReportCleanupJob = (
        _ReportStub, _ScanStub, _TargetStub, _ReportCleanupJobStub
    )


class FakeLifecycleSession:
    """In-memory AsyncSession double for Stage 8 transactional cleanup tests."""

    def __init__(self, reports=None, jobs=None, fail_commit=False):
        self.reports = dict(reports or {})
        self.jobs = dict(jobs or {})
        self.fail_commit = fail_commit
        self.commits = 0
        self.rollbacks = 0
        self.deleted = False

    async def execute(self, stmt, params=None):
        if params:
            job = self.jobs.get(params["id"])
            matched = job is not None and job.locked_by == params["owner"]
            if matched:
                job.status = params["status"]
            return SimpleNamespace(rowcount=int(matched))
        is_job = any(c is _ReportCleanupJobStub.id for c in stmt.columns)
        rows = [vars(r) for r in (self.jobs if is_job else self.reports).values()]
        return FakeResult([tuple(r.values()) for r in stmt.evaluate(rows)])

    def add(self, obj):
        if hasattr(obj, "relative_path") and hasattr(obj, "status"):
            obj.id = uuid.uuid4()
            self.jobs[obj.id] = obj

    async def delete(self, obj):
        self.deleted = True

    async def commit(self):
        if self.fail_commit:
            raise RuntimeError("simulated commit failure")
        self.commits += 1

    async def rollback(self):
        self.rollbacks += 1


def get_stage8_module(module_path: str, alias: str):
    if module_path == "core/report_storage.py":
        from core import report_storage
        return report_storage
    import importlib.util
    from pathlib import Path
    path = Path(BACKEND_DIR) / module_path
    spec = importlib.util.spec_from_file_location(alias, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod
