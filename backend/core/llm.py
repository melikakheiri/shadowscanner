"""
اتصال اختیاری به یک LLM محلی (Ollama) برای دستیار — فاز ۷.

قانون: اگر SHADOWSCAN_OLLAMA_URL خالی باشد، هیچ درخواستی به هیچ سرویسی ارسال
نمی‌شود و دستیار فقط قاعده‌ای کار می‌کند. هیچ کلید/سکرتی هم در پرامپت یا پاسخ
ذخیره نمی‌شود (همان قانون redact اسکنر).
"""

from __future__ import annotations

import json
import re

SECRET_RE = re.compile(r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*\S+")


def redact_secrets(text: str) -> str:
    return SECRET_RE.sub(lambda m: m.group(1) + "=[REDACTED]", text or "")


def build_explain_prompt(question: str, context: dict, history: list[dict] | None = None) -> str:
    """پرامپت توضیح یافته از داده‌های واقعی دیتابیس (بدون سکرت)."""
    findings = context.get("findings") or []
    lines = [
        "تو دستیار امنیتی ShadowScanner هستی. فقط بر اساس داده‌های زیر پاسخ بده؛",
        "اگر داده کافی نیست صادقانه بگو. هرگز مقدار سکرت تکرار نکن. پاسخ را فارسی و کوتاه بنویس.",
        "",
        "## یافته‌های مرتبط",
    ]

    for item in findings[:8]:
        lines.append(
            json.dumps(
                {
                    "id": str(item.get("id", ""))[:8],
                    "severity": item.get("severity"),
                    "category": item.get("category"),
                    "cwe": item.get("cwe_id"),
                    "title": item.get("title"),
                    "location": item.get("location"),
                    "remediation": item.get("remediation"),
                    "evidence": redact_secrets(str(item.get("evidence_summary") or ""))[:400],
                },
                ensure_ascii=False,
            )
        )

    for turn in (history or [])[-6:]:
        role = "کاربر" if turn.get("role") == "user" else "دستیار"
        lines.append(f"{role}: {redact_secrets(str(turn.get('content') or ''))[:500]}")

    lines.append("")
    lines.append(f"پرسش کاربر: {question}")
    return "\n".join(lines)


async def ask_ollama(
    question: str,
    context: dict,
    *,
    base_url: str,
    model: str,
    history: list[dict] | None = None,
    timeout: float = 60.0,
    client=None,
) -> dict:
    """
    فراخوانی /api/chat در Ollama. client اختیاری است (httpx.AsyncClient) تا در تست
    با یک شیء ساختگی جایگزین شود. خطاها به‌صورت {"ok": False, "error": …} برمی‌گردند.
    """
    payload = {
        "model": model,
        "stream": False,
        "messages": [{"role": "user", "content": build_explain_prompt(question, context, history)}],
    }

    try:
        if client is None:
            import httpx

            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as local:
                response = await local.post(f"{base_url.rstrip('/')}/api/chat", json=payload)
        else:
            response = await client.post(f"{base_url.rstrip('/')}/api/chat", json=payload)

        status = int(getattr(response, "status_code", 0) or 0)

        if status != 200:
            return {"ok": False, "error": f"ollama returned {status}"}

        data = response.json()
        text = (data.get("message") or {}).get("content") or ""
        if not text.strip():
            return {"ok": False, "error": "Empty Ollama reply"}
        return {"ok": True, "text": redact_secrets(text).strip(), "model": data.get("model", model)}

    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
