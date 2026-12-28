"""Revision-bound PostgreSQL schema validation & safe legacy stamp protection.

The reference schema is bound to an explicit Alembic revision (0001 in this
release) and derived from migration operations, never from the current
Base.metadata alone. Only schema metadata is inspected; no row data, credentials
or connection strings are stored in results. Extensible for future revisions.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any

from core.secure_logging import redact_secrets

STAMP_LOCK_KEY = 424242424242
DEFAULT_REFERENCE_REVISION = "0001"
APP_TABLE_PREFIXES = (
    "engagement", "target", "auth_config", "scan", "analyzer_log",
    "finding", "evidence", "report", "alembic_version",
)

try:
    from models.database import DatabaseStartupError
except ImportError:  # pragma: no cover - standalone import
    class DatabaseStartupError(RuntimeError):
        is_migration_failure = False


class SchemaValidationError(DatabaseStartupError):
    """Legacy schema cannot be proven compatible with the expected revision."""

    is_migration_failure = True

    def __init__(self, message: str, result: "SchemaValidationResult | None" = None) -> None:
        super().__init__(redact_secrets(message))
        self.result = result


@dataclass(frozen=True)
class TableSpec:
    columns: dict[str, dict] = field(default_factory=dict)
    primary_key: tuple[str, ...] = ()
    foreign_keys: tuple[dict, ...] = ()
    unique_constraints: tuple[tuple[str, ...], ...] = ()
    check_constraints: tuple[str, ...] = ()
    indexes: tuple[dict, ...] = ()


@dataclass
class SchemaValidationResult:
    status: str = "unknown"
    expected_revision: str = DEFAULT_REFERENCE_REVISION
    detected_revision: Any = None
    missing_tables: list[str] = field(default_factory=list)
    unexpected_tables: list[str] = field(default_factory=list)
    missing_columns: list[str] = field(default_factory=list)
    unexpected_columns: list[str] = field(default_factory=list)
    type_mismatches: list[str] = field(default_factory=list)
    nullable_mismatches: list[str] = field(default_factory=list)
    missing_constraints: list[str] = field(default_factory=list)
    constraint_mismatches: list[str] = field(default_factory=list)
    missing_indexes: list[str] = field(default_factory=list)
    default_mismatches: list[str] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)
    application_tables: list[str] = field(default_factory=list)
    unrelated_tables: list[str] = field(default_factory=list)
    is_compatible: bool = False

    def to_dict(self) -> dict:
        raw = json.dumps(vars(self), ensure_ascii=False, default=str)
        return json.loads(redact_secrets(raw))


_TYPE_ALIASES = {
    "character varying": "varchar", "varchar": "varchar",
    "character": "char", "char": "char", "text": "text",
    "uuid": "uuid", "jsonb": "jsonb", "json": "json",
    "boolean": "boolean", "bool": "boolean",
    "integer": "integer", "int": "integer", "int4": "integer",
    "bigint": "bigint", "int8": "bigint", "smallint": "smallint", "int2": "smallint",
    "double precision": "double_precision", "float": "double_precision",
    "float8": "double_precision", "real": "real", "float4": "real",
    "timestamp with time zone": "timestamptz", "timestamptz": "timestamptz",
    "timestamp without time zone": "timestamp", "timestamp": "timestamp",
    "date": "date", "time without time zone": "time", "time": "time",
    "numeric": "numeric", "decimal": "numeric", "bytea": "bytea", "array": "array",
}


def normalize_type(type_obj: Any) -> str:
    """Canonical PostgreSQL type: ignores equivalent spellings and names."""
    text = str(type_obj or "").strip().lower()
    match = re.match(r"^([a-z][a-z0-9 _]*)", text)
    base = match.group(1).strip() if match else text
    canonical = _TYPE_ALIASES.get(base, base.replace(" ", "_"))
    if canonical == "timestamp" and "timezone=true" in text:
        return "timestamptz"
    if canonical in {"varchar", "char"}:
        length = re.search(r"\((\d+)\)", text) or re.search(r"length=(\d+)", text)
        return f"{canonical}({length.group(1)})" if length else canonical
    if canonical == "numeric":
        nums = re.findall(r"\d+", text)
        if nums:
            return f"numeric({nums[0]},{nums[1] if len(nums) > 1 else '0'})"
        return "numeric"
    return canonical


def normalize_default(value: Any) -> str | None:
    """Canonical server default (strips PostgreSQL casts and quotes)."""
    if value is None:
        return None
    text = str(value).strip()
    text = re.sub(r"::[a-z0-9_ .\[\]]+", "", text, flags=re.IGNORECASE)
    text = text.strip("'\"() ").lower()
    return text or None


def normalize_ondelete(value: Any) -> str | None:
    text = str(value or "").strip().upper()
    return None if text in {"", "NO ACTION"} else text


def normalize_check(value: str) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def _cols(*items) -> dict[str, dict]:
    return {
        name: {"type": normalize_type(t), "nullable": bool(nullable), "default": normalize_default(default)}
        for name, t, nullable, default in items
    }


def _fk(columns, referred_table, referred_columns, ondelete=None) -> dict:
    return {
        "columns": tuple(columns),
        "referred_table": referred_table,
        "referred_columns": tuple(referred_columns),
        "ondelete": normalize_ondelete(ondelete),
    }


def _fk_key(fk: dict) -> str:
    return (
        f"({','.join(fk['columns'])}) -> {fk['referred_table']}"
        f"({','.join(fk['referred_columns'])}) ondelete={fk.get('ondelete') or 'NO_ACTION'}"
    )


# Revision-bound reference schema: exact tables/columns/constraints created by 0001_initial_schema.py.
# Future revisions extend this mapping or are replayed via Alembic operations below.
REVISION_SCHEMAS: dict[str, dict[str, TableSpec]] = {
    "0001": {
        "engagements": TableSpec(_cols(
            ("id", "varchar(40)", False, None),
            ("authorized_by", "varchar(255)", False, None),
            ("target", "text", False, None),
            ("scope", "text", False, None),
            ("scan_type", "varchar(50)", False, None),
            ("scan_id", "varchar(64)", True, None),
            ("client_ip", "varchar(64)", False, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",)),
        "targets": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("name", "varchar(255)", False, None),
            ("base_url", "varchar(2048)", False, None),
            ("description", "text", True, None),
            ("scope_config", "jsonb", False, None),
            ("created_at", "timestamptz", False, None),
            ("updated_at", "timestamptz", False, None),
        ), primary_key=("id",)),
        "auth_configs": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("target_id", "uuid", False, None),
            ("auth_type", "varchar(50)", False, None),
            ("login_url", "varchar(2048)", True, None),
            ("username", "varchar(255)", True, None),
            ("password", "text", True, None),
            ("cookies", "jsonb", False, None),
            ("headers", "jsonb", False, None),
            ("form_fields", "jsonb", False, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("target_id",), "targets", ("id",), "CASCADE"),
        )),
        "scans": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("target_id", "uuid", False, None),
            ("auth_config_id", "uuid", True, None),
            ("status", "varchar(50)", False, None),
            ("scan_type", "varchar(50)", False, None),
            ("config", "jsonb", False, None),
            ("started_at", "timestamptz", True, None),
            ("completed_at", "timestamptz", True, None),
            ("error_message", "text", True, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("auth_config_id",), "auth_configs", ("id",)),
            _fk(("target_id",), "targets", ("id",)),
        )),
        "analyzer_logs": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("scan_id", "uuid", False, None),
            ("analyzer_name", "varchar(100)", False, None),
            ("status", "varchar(50)", True, None),
            ("duration_ms", "integer", True, None),
            ("items_checked", "integer", False, None),
            ("items_found", "integer", False, None),
            ("error_message", "text", True, None),
            ("raw_output", "jsonb", False, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("scan_id",), "scans", ("id",), "CASCADE"),
        )),
        "findings": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("scan_id", "uuid", False, None),
            ("title", "varchar(500)", False, None),
            ("description", "text", False, None),
            ("severity", "varchar(20)", False, None),
            ("confidence", "varchar(20)", False, None),
            ("category", "varchar(100)", False, None),
            ("cwe_id", "varchar(20)", True, None),
            ("cvss_score", "double_precision", True, None),
            ("cvss_vector", "varchar(255)", True, None),
            ("impact", "text", True, None),
            ("remediation", "text", True, None),
            ("location", "varchar(2048)", True, None),
            ("parameter", "varchar(255)", True, None),
            ("http_method", "varchar(20)", True, None),
            ("evidence_summary", "text", True, None),
            ("is_exploited", "boolean", False, None),
            ("risk_score", "double_precision", True, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("scan_id",), "scans", ("id",), "CASCADE"),
        )),
        "reports": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("scan_id", "uuid", False, None),
            ("format", "varchar(20)", False, None),
            ("file_path", "varchar(2048)", True, None),
            ("file_size", "integer", True, None),
            ("summary", "jsonb", False, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("scan_id",), "scans", ("id",), "CASCADE"),
        )),
        "scan_phases": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("scan_id", "uuid", False, None),
            ("phase_name", "varchar(100)", False, None),
            ("status", "varchar(50)", False, None),
            ("progress", "integer", False, None),
            ("started_at", "timestamptz", True, None),
            ("completed_at", "timestamptz", True, None),
            ("raw_output", "jsonb", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("scan_id",), "scans", ("id",), "CASCADE"),
        )),
        "evidence": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("finding_id", "uuid", False, None),
            ("type", "varchar(50)", False, None),
            ("title", "varchar(500)", True, None),
            ("request_data", "text", True, None),
            ("response_data", "text", True, None),
            ("payload", "text", True, None),
            ("raw_data", "text", True, None),
            ("extra_data", "jsonb", False, None),
            ("created_at", "timestamptz", False, None),
        ), primary_key=("id",), foreign_keys=(
            _fk(("finding_id",), "findings", ("id",), "CASCADE"),
        )),
        "finding_fingerprints": TableSpec(_cols(
            ("fingerprint", "varchar(32)", False, None),
            ("target_id", "uuid", False, None),
            ("finding_id", "uuid", False, None),
            ("category", "varchar(100)", False, None),
            ("cwe_id", "varchar(20)", False, None),
            ("location_norm", "text", False, None),
            ("severity", "varchar(20)", False, None),
            ("first_seen_scan_id", "uuid", False, None),
            ("last_seen_scan_id", "uuid", False, None),
            ("seen_in_scans", "jsonb", False, None),
            ("occurrences", "integer", False, None),
            ("is_new", "boolean", False, None),
            ("first_seen_at", "timestamptz", False, None),
            ("last_seen_at", "timestamptz", False, None),
        ), primary_key=("fingerprint", "target_id"), foreign_keys=(
            _fk(("target_id",), "targets", ("id",), "CASCADE"),
            _fk(("finding_id",), "findings", ("id",), "CASCADE"),
        )),
    },
    "0002": {
        **REVISION_SCHEMAS["0001"],
        "finding_triage": TableSpec(_cols(
            ("finding_id", "uuid", False, None),
            ("status", "varchar(20)", False, None),
            ("validation", "varchar(20)", False, None),
            ("note", "text", False, None),
            ("updated_at", "timestamptz", False, None),
            ("version", "integer", False, "1"),
        ), primary_key=("finding_id",), foreign_keys=(
            _fk(("finding_id",), "findings", ("id",), "CASCADE"),
        )),
    },
    "0003": {
        **REVISION_SCHEMAS["0002"],
        "report_cleanup_jobs": TableSpec(_cols(
            ("id", "uuid", False, None),
            ("report_id", "uuid", True, None),
            ("relative_path", "varchar(2048)", False, None),
            ("status", "varchar(20)", False, "pending"),
            ("attempts", "integer", False, "0"),
            ("max_attempts", "integer", False, "5"),
            ("next_retry_at", "timestamptz", False, "now()"),
            ("created_at", "timestamptz", False, "now()"),
            ("updated_at", "timestamptz", False, "now()"),
            ("completed_at", "timestamptz", True, None),
            ("last_error", "text", True, None),
            ("locked_at", "timestamptz", True, None),
            ("locked_by", "varchar(100)", True, None),
        ), primary_key=("id",), indexes=(
            {"columns": ("status", "next_retry_at"), "unique": False},
            {"columns": ("relative_path",), "unique": False},
        )),
    },
}


class _RecordingOps:
    """Replay Alembic upgrade() operations into structured TableSpec objects."""

    def __init__(self) -> None:
        self.tables: dict[str, TableSpec] = {}

    def create_table(self, name: str, *columns, **kw) -> None:
        import sqlalchemy as sa

        table = sa.Table(name, sa.MetaData(), *columns)
        cols = {
            c.name: {
                "type": normalize_type(c.type),
                "nullable": bool(c.nullable),
                "default": normalize_default(c.server_default.arg if c.server_default else None),
            }
            for c in table.columns
        }
        pk = tuple(c.name for c in table.primary_key.columns)
        fks = tuple(
            _fk(
                [c.name for c in fk.columns],
                fk.referred_table.name,
                [e.column.name for e in fk.elements],
                fk.ondelete,
            )
            for fk in table.foreign_key_constraints
        )
        uniques = tuple(
            tuple(sorted(c.name for c in uc.columns))
            for uc in table.constraints
            if isinstance(uc, sa.UniqueConstraint)
        )
        checks = tuple(
            normalize_check(str(ck.sqltext))
            for ck in table.constraints
            if isinstance(ck, sa.CheckConstraint)
        )
        self.tables[name] = TableSpec(cols, pk, fks, uniques, checks, ())

    def create_index(self, index_name: str, table_name: str, columns, **kw) -> None:
        spec = self.tables.get(table_name)
        if spec is None:
            return
        cols = tuple(c if isinstance(c, str) else getattr(c, "name", str(c)) for c in columns)
        self.tables[table_name] = replace(
            spec,
            indexes=spec.indexes + ({"columns": cols, "unique": bool(kw.get("unique", False))},),
        )

    def add_column(self, table_name: str, column, **kw) -> None:
        spec = self.tables.get(table_name)
        if spec is None:
            return
        cols = dict(spec.columns)
        cols[column.name] = {
            "type": normalize_type(column.type),
            "nullable": bool(column.nullable),
            "default": normalize_default(column.server_default.arg if column.server_default else None),
        }
        self.tables[table_name] = replace(spec, columns=cols)

    def drop_column(self, table_name: str, column_name: str, **kw) -> None:
        spec = self.tables.get(table_name)
        if spec is None:
            return
        cols = dict(spec.columns)
        cols.pop(column_name, None)
        self.tables[table_name] = replace(spec, columns=cols)

    def drop_table(self, name: str, **kw) -> None:
        self.tables.pop(name, None)

    def drop_index(self, index_name: str, table_name: str | None = None, **kw) -> None:
        spec = self.tables.get(table_name or "")
        if spec:
            self.tables[table_name] = replace(
                spec, indexes=tuple(i for i in spec.indexes if i.get("name") != index_name)
            )

    def execute(self, sql, *args, **kw) -> None:
        # Data migrations do not change schema metadata; raw DDL is not replayed here.
        return None


def expected_schema_for_revision(revision: str, alembic_dir: str | Path | None = None) -> dict[str, TableSpec]:
    """Resolve reference schema for a specific revision (replay Alembic ops, else revision map)."""
    if alembic_dir:
        try:
            from alembic.config import Config
            from alembic.script import ScriptDirectory

            cfg = Config(str(Path(alembic_dir) / "alembic.ini")) if Path(alembic_dir).name == "alembic.ini" else Config()
            cfg.set_main_option("script_location", str(alembic_dir))
            script = ScriptDirectory.from_config(cfg)
            if script.get_revision(revision) is not None:
                recorder = _RecordingOps()
                chain = list(reversed(list(script.walk_revisions("base", revision))))
                for rev in chain:
                    module = rev.module
                    original_op = getattr(module, "op", None)
                    try:
                        setattr(module, "op", recorder)
                        module.upgrade()
                    finally:
                        if original_op is not None:
                            setattr(module, "op", original_op)
                if recorder.tables:
                    return recorder.tables
        except Exception:
            # Offline/minimal environments fall back to the revision-bound static map.
            pass
    if revision in REVISION_SCHEMAS:
        return REVISION_SCHEMAS[revision]
    raise SchemaValidationError(f"No reference schema registered for revision {revision}")


def inspect_schema(inspector) -> dict[str, TableSpec]:
    """Collect actual PostgreSQL schema via SQLAlchemy Inspector (read-only)."""
    tables: dict[str, TableSpec] = {}
    for table in inspector.get_table_names():
        cols = {
            c["name"]: {
                "type": normalize_type(c.get("type")),
                "nullable": bool(c.get("nullable", True)),
                "default": normalize_default(c.get("default")),
            }
            for c in inspector.get_columns(table)
        }
        pk_info = inspector.get_pk_constraint(table) or {}
        pk = tuple(pk_info.get("constrained_columns") or ())
        fks = tuple(
            _fk(
                fk.get("constrained_columns") or (),
                fk.get("referred_table") or "",
                fk.get("referred_columns") or (),
                (fk.get("options") or {}).get("ondelete") or fk.get("ondelete"),
            )
            for fk in inspector.get_foreign_keys(table)
        )
        uniques = tuple(
            tuple(sorted(u.get("column_names") or ()))
            for u in inspector.get_unique_constraints(table)
        )
        checks = tuple(
            normalize_check(ck.get("sqltext") or "")
            for ck in inspector.get_check_constraints(table)
        )
        indexes = tuple(
            {"columns": tuple(ix.get("column_names") or ()), "unique": bool(ix.get("unique", False))}
            for ix in inspector.get_indexes(table)
        )
        tables[table] = TableSpec(cols, pk, fks, uniques, checks, indexes)
    return tables


def compare_schemas(
    expected: dict[str, TableSpec],
    actual: dict[str, TableSpec],
    *,
    expected_revision: str = DEFAULT_REFERENCE_REVISION,
    detected_revision: Any = None,
    status: str = "incompatible",
    validation_errors: list[str] | None = None,
) -> SchemaValidationResult:
    """Semantic comparison; auto-generated constraint names and type aliases are ignored."""
    result = SchemaValidationResult(
        status=status,
        expected_revision=expected_revision,
        detected_revision=detected_revision,
    )
    expected_names, actual_names = set(expected), set(actual)
    app_owned = {t for t in actual_names if t.startswith(APP_TABLE_PREFIXES)}
    result.application_tables = sorted(app_owned)
    result.unrelated_tables = sorted(actual_names - expected_names - app_owned)
    result.missing_tables = sorted(expected_names - actual_names)
    result.unexpected_tables = sorted(app_owned - expected_names)

    for table in sorted(expected_names & actual_names):
        exp, act = expected[table], actual[table]
        ec, ac = exp.columns, act.columns
        for col in sorted(set(ec) - set(ac)):
            result.missing_columns.append(f"{table}.{col}")
        for col in sorted(set(ac) - set(ec)):
            result.unexpected_columns.append(f"{table}.{col}")
        for col in sorted(set(ec) & set(ac)):
            if ec[col]["type"] != ac[col]["type"]:
                result.type_mismatches.append(
                    f"{table}.{col}: expected={ec[col]['type']} actual={ac[col]['type']}"
                )
            if ec[col]["nullable"] != ac[col]["nullable"]:
                result.nullable_mismatches.append(
                    f"{table}.{col}: expected={'nullable' if ec[col]['nullable'] else 'not_null'} "
                    f"actual={'nullable' if ac[col]['nullable'] else 'not_null'}"
                )
            if ec[col]["default"] != ac[col]["default"]:
                result.default_mismatches.append(
                    f"{table}.{col}: expected={ec[col]['default']} actual={ac[col]['default']}"
                )
        if exp.primary_key != act.primary_key:
            target = result.missing_constraints if not act.primary_key else result.constraint_mismatches
            target.append(f"{table}: PK expected={exp.primary_key} actual={act.primary_key}")
        exp_fks = {_fk_key(f) for f in exp.foreign_keys}
        act_fks = {_fk_key(f) for f in act.foreign_keys}
        for key in sorted(exp_fks - act_fks):
            result.missing_constraints.append(f"{table}: FK {key}")
        for key in sorted(act_fks - exp_fks):
            result.constraint_mismatches.append(f"{table}: unexpected FK {key}")
        exp_uq = {tuple(sorted(u)) for u in exp.unique_constraints}
        act_uq = {tuple(sorted(u)) for u in act.unique_constraints}
        for key in sorted(exp_uq - act_uq):
            result.missing_constraints.append(f"{table}: UNIQUE {key}")
        for key in sorted(act_uq - exp_uq):
            result.constraint_mismatches.append(f"{table}: unexpected UNIQUE {key}")
        exp_ck = {normalize_check(c) for c in exp.check_constraints}
        act_ck = {normalize_check(c) for c in act.check_constraints}
        for key in sorted(exp_ck - act_ck):
            result.missing_constraints.append(f"{table}: CHECK {key}")
        for key in sorted(act_ck - exp_ck):
            result.constraint_mismatches.append(f"{table}: unexpected CHECK {key}")
        backing = {tuple(sorted(u)) for u in act_uq} | {tuple(sorted(act.primary_key))}
        exp_ix = {(tuple(sorted(i["columns"])), bool(i.get("unique"))) for i in exp.indexes}
        act_ix = {
            (tuple(sorted(i["columns"])), bool(i.get("unique")))
            for i in act.indexes
            if tuple(sorted(i["columns"])) not in backing
        }
        for cols, unique in sorted(exp_ix - act_ix):
            result.missing_indexes.append(f"{table}: INDEX {cols} unique={unique}")
        for cols, unique in sorted(act_ix - exp_ix):
            result.constraint_mismatches.append(f"{table}: unexpected INDEX {cols} unique={unique}")

    result.validation_errors = [redact_secrets(str(e)) for e in (validation_errors or [])]
    result.is_compatible = not any([
        result.missing_tables, result.unexpected_tables, result.missing_columns,
        result.unexpected_columns, result.type_mismatches, result.nullable_mismatches,
        result.missing_constraints, result.constraint_mismatches, result.missing_indexes,
        result.default_mismatches, result.validation_errors,
    ])
    if status == "incompatible" and result.is_compatible:
        result.status = "compatible"
    return result


def validate_schema_sync(
    alembic_dir: str | Path | None,
    revision: str,
    inspector,
    *,
    detected_revision: Any = None,
    status: str = "incompatible",
    validation_errors: list[str] | None = None,
) -> SchemaValidationResult:
    """Read-only schema validation against a specific revision."""
    errors = list(validation_errors or [])
    expected: dict[str, TableSpec] = {}
    try:
        expected = expected_schema_for_revision(revision, alembic_dir)
    except Exception as exc:
        errors.append("expected schema: " + redact_secrets(str(exc)))
    actual: dict[str, TableSpec] = {}
    try:
        actual = inspect_schema(inspector)
    except Exception as exc:
        errors.append("inspector: " + redact_secrets(str(exc)))
        return SchemaValidationResult(
            status="validation_failed",
            expected_revision=revision,
            detected_revision=detected_revision,
            validation_errors=errors,
            is_compatible=False,
        )
    if errors:
        return SchemaValidationResult(
            status="validation_failed",
            expected_revision=revision,
            detected_revision=detected_revision,
            validation_errors=errors,
            is_compatible=False,
        )
    return compare_schemas(
        expected, actual,
        expected_revision=revision,
        detected_revision=detected_revision,
        status=status,
    )


async def validate_schema_for_revision(
    alembic_dir: str | Path,
    revision: str,
    engine,
    *,
    detected_revision: Any = None,
) -> SchemaValidationResult:
    """Read-only validation used by startup while holding the advisory lock."""
    from sqlalchemy import inspect as sa_inspect

    async with engine.connect() as connection:
        def _run(sync_conn):
            inspector = sa_inspect(sync_conn)
            return validate_schema_sync(
                alembic_dir, revision, inspector,
                detected_revision=detected_revision,
                status="incompatible",
            )
        return await connection.run_sync(_run)


async def validate_schema(
    database_url: str,
    *,
    revision: str = DEFAULT_REFERENCE_REVISION,
    alembic_dir: str | Path | None = None,
) -> SchemaValidationResult:
    """Strictly read-only CLI/API entry point: no migration, stamp, create_all or fallback."""
    from sqlalchemy import inspect as sa_inspect
    from sqlalchemy.ext.asyncio import create_async_engine

    engine = create_async_engine(database_url)
    try:
        async with engine.connect() as connection:
            def _run(sync_conn):
                inspector = sa_inspect(sync_conn)
                tables = inspector.get_table_names()
                version_rows: list[str] = []
                if "alembic_version" in tables:
                    version_rows = [
                        r[0] for r in sync_conn.exec_driver_sql("SELECT version_num FROM alembic_version").fetchall()
                    ]
                detected = version_rows if version_rows else ("legacy" if tables else None)
                state = "compatible" if len(version_rows) == 1 else "incompatible"
                return validate_schema_sync(
                    alembic_dir, revision, inspector,
                    detected_revision=detected,
                    status=state,
                )
            return await connection.run_sync(_run)
    finally:
        await engine.dispose()


def format_mismatch_report(result: SchemaValidationResult) -> str:
    """Short, sanitized diagnostic summary for startup errors."""
    parts = []
    for attr in (
        "missing_tables", "unexpected_tables", "missing_columns", "unexpected_columns",
        "type_mismatches", "nullable_mismatches", "missing_constraints",
        "constraint_mismatches", "missing_indexes", "default_mismatches", "validation_errors",
    ):
        items = getattr(result, attr, [])
        if items:
            parts.append(f"{attr}={items[:8]}")
    return "; ".join(parts) if parts else "no details"
