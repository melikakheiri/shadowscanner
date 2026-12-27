"""
تحلیل AST پایتون — جریان داده‌ی ساده (source → sink) در یک اسکوپ.

قواعد regex اسکن سورس تک‌خط‌اند و این الگو را می‌ از دست می‌دهند:

    query = f"SELECT * FROM users WHERE id = {user_id}"   # خط ۱
    cursor.execute(query)                                   # خط ۲  ← sink

این ماژول با ast کتابخانه‌ی استاندارد:
  ۱) متغیرهایی که با f-string / format / % / الحاق رشته ساخته می‌شوند و کلیدواژه‌ی SQL
     دارند به‌عنوان «رشته‌ی داینامیک SQL» علامت می‌خورند؛
  ۲) اگر آن متغیر (یا خود رشته‌ی داینامیک) به execute/executemany/executescript برسد
     → یافته‌ی CWE-89 در خط ساخت رشته؛
  ۳) همین منطق برای sinkهای اجرای فرمان (os.system، subprocess.*، shell=True) → CWE-78.

پارامتری‌شدن (execute("... WHERE id = ?", (id,))) یا ثابت بودن رشته → هیچ یافته‌ای نیست.
کد هرگز اجرا نمی‌شود.
"""

from __future__ import annotations

import ast

SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ", "from ")
SQL_SINKS = {"execute", "executemany", "executescript"}
CMD_FUNC_SINKS = {"system", "popen", "run", "call", "check_output", "check_call", "Popen"}
CMD_MODULES = {"os", "subprocess", "commands"}
SHELL_FUNC_SINKS = {"run", "call", "check_output", "check_call", "Popen"}


class TaintHit:
    __slots__ = ("line", "cwe", "kind", "title", "sink", "variable")

    def __init__(self, line: int, cwe: str, kind: str, title: str, sink: str, variable: str = "") -> None:
        self.line = line
        self.cwe = cwe
        self.kind = kind
        self.title = title
        self.sink = sink
        self.variable = variable

    def as_dict(self) -> dict:
        return {"line": self.line, "cwe": self.cwe, "kind": self.kind, "title": self.title, "sink": self.sink, "variable": self.variable}


def _string_parts(node) -> list[str]:
    """همه‌ی ثابت‌های رشته‌ای داخل یک عبارت (برای تشخیص کلیدواژه‌ی SQL)."""
    parts: list[str] = []

    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            parts.append(sub.value)

    return parts


def _has_sql_keyword(node) -> bool:
    text = " ".join(_string_parts(node)).lower()
    return any(keyword in text for keyword in SQL_KEYWORDS)


def _is_dynamic_string(node) -> bool:
    """آیا این عبارت رشته‌ای است که با مقدار غیرثابت ساخته شده؟"""
    if isinstance(node, ast.JoinedStr):
        return True

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        has_str = any(isinstance(c, ast.Constant) and isinstance(c.value, str) for c in (node.left, node.right))
        has_dynamic = any(isinstance(c, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.JoinedStr, ast.BinOp)) for c in (node.left, node.right))
        return bool(has_str and has_dynamic)

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"str", "format"}:
        return False

    return False


def _is_sql_sink(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Attribute) and call.func.attr in SQL_SINKS and bool(call.args)


def _is_command_sink(call: ast.Call):
    """نام فرمان را برمی‌گرداند اگر call یک sink اجرای فرمان باشد، وگرنه None."""
    func = call.func

    if isinstance(func, ast.Attribute):
        if isinstance(func.value, ast.Name) and func.value.id in CMD_MODULES and func.attr in CMD_FUNC_SINKS:
            return f"{func.value.id}.{func.attr}"
        if func.attr in CMD_FUNC_SINKS and func.attr in {"system", "popen"}:
            return f".{func.attr}"

    if isinstance(func, ast.Name) and func.id in {"system", "popen"}:
        return func.id

    return None


def _has_shell_true(call: ast.Call) -> bool:
    return any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in call.keywords)


def _check_call(call: ast.Call, tainted: dict, hits: list, source_lines: list[str]) -> None:
    if _is_sql_sink(call):
        arg = call.args[0]

        if _is_dynamic_string(arg) and _has_sql_keyword(arg):
            hits.append(TaintHit(arg.lineno, "CWE-89", "sqli_taint", "رشته‌ی SQL با مقدار غیرثابت مستقیماً به execute() داده شده", f".{call.func.attr}" if isinstance(call.func, ast.Attribute) else "execute"))
            return

        if isinstance(arg, ast.Name) and arg.id in tainted:
            line = tainted[arg.id]
            hits.append(TaintHit(line, "CWE-89", "sqli_taint", f"متغیر «{arg.id}» از رشته‌ی SQL داینامیک ساخته و به execute() داده شده", "execute", arg.id))
        return

    cmd = _is_command_sink(call)

    if cmd:
        for arg in list(call.args) + [kw.value for kw in call.keywords if kw.arg in {"args", "cmd", "command"}]:
            if _is_dynamic_string(arg):
                hits.append(TaintHit(arg.lineno, "CWE-78", "command_taint", f"فرمان با مقدار غیرثابت به {cmd}() داده شده", cmd))
                return
            if isinstance(arg, ast.Name) and arg.id in tainted:
                hits.append(TaintHit(tainted[arg.id], "CWE-78", "command_taint", f"متغیر «{arg.id}» به {cmd}() داده شده", cmd, arg.id))
                return

        if _has_shell_true(call) and call.args and _is_dynamic_string(call.args[0]):
            hits.append(TaintHit(call.args[0].lineno, "CWE-78", "command_taint", "shell=True با فرمان داینامیک", cmd))


def analyze_python(code: str, errors: list[dict] | None = None) -> list[dict]:
    """اجرای تحلیل روی کد پایتون؛ در خطای سینتکس لیست خالی و (در صورت وجود errors) ثبت خطا."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as exc:
        if errors is not None:
            errors.append(
                {
                    "line": getattr(exc, "lineno", None) or 0,
                    "message": f"{type(exc).__name__}: {exc}"[:200],
                }
            )
        return []

    hits: list[TaintHit] = []

    scopes = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    scopes.append(tree)  # سطح ماژول هم یک اسکوپ است

    seen_lines: set[tuple[int, str]] = set()

    for scope in scopes:
        tainted: dict[str, int] = {}

        for node in ast.walk(scope):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if _is_dynamic_string(node.value) and _has_sql_keyword(node.value):
                    tainted[node.targets[0].id] = node.lineno

            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and isinstance(node.target, ast.Name):
                if node.value is not None and _is_dynamic_string(node.value) and _has_sql_keyword(node.value):
                    tainted[node.target.id] = node.lineno

            elif isinstance(node, ast.Call):
                _check_call(node, tainted, hits, [])

    result = []
    for hit in hits:
        key = (hit.line, hit.cwe)
        if key in seen_lines:
            continue
        seen_lines.add(key)
        result.append(hit.as_dict())

    result.sort(key=lambda item: (item["line"], item["cwe"]))
    return result
