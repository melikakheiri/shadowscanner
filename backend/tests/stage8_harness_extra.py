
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

    async def execute(self, stmt):
        is_job = any(getattr(c, "owner", "") == "ReportCleanupJob" for c in getattr(stmt, "columns", []))
        stmt._rows = list(self.jobs.values() if is_job else self.reports.values())
        return FakeResult(stmt.evaluate(stmt._rows))

    def add(self, obj):
        if hasattr(obj, "relative_path") and hasattr(obj, "status"):
            self.jobs[getattr(obj, "id", len(self.jobs) + 1)] = obj

    async def delete(self, obj):
        self.deleted = True

    async def commit(self):
        if self.fail_commit:
            raise RuntimeError("simulated commit failure")
        self.commits += 1

    async def rollback(self):
        self.rollbacks += 1


def get_stage8_module(module_path: str, alias: str):
    import importlib.util
    from pathlib import Path
    path = Path(BACKEND_DIR) / module_path
    spec = importlib.util.spec_from_file_location(alias, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod
