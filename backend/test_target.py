from fastapi import FastAPI, Request, Response
from fastapi.responses import RedirectResponse

app = FastAPI(title="SHADOWSCAN Local Test Target")


@app.get("/")
def index(request: Request, response: Response):
    # تنظیمات عمداً ناامن برای تست Header Analyzer
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"


@app.get("/search")
def search(q: str = ""):
    """عمداً ناامن: بازتاب بدون escape (XSS) + خطای SQL با کوتیشن (SQLi)."""
    results = 3
    if "1 AND 1=2" in q:
        results = 0
    snippet = f"<p>Results for: {q}</p><ul>" + "".join(f"<li>item {i}</li>" for i in range(results)) + "</ul>"
    if "'" in q:
        snippet += "<div class='error'>You have an error in your SQL syntax; check the manual near ''a''</div>"
    return Response(snippet, media_type="text/html")


@app.get("/api/items")
def items(id: str = "1"):
    """عمداً ناامن: خطای SQL با کوتیشن، رفتار Boolean با AND."""
    if "'" in id:
        return Response("unclosed quotation mark before character", media_type="text/plain", status_code=500)
    count = 0 if "1 AND 1=2" in id else 3
    return {"items": [{"id": i} for i in range(count)]}


@app.get("/login")
def login(next: str = "/"):
    """عمداً ناامن: ریدایرکت به هر مقصدی (Open Redirect)."""
    return RedirectResponse(next, status_code=302)


@app.get("/contact")
def contact_form():
    return Response(
        "<html><body><form method='post' action='/contact'><input name='message'><textarea name='body'></textarea><button>send</button></form></body></html>",
        media_type="text/html",
    )


@app.post("/contact")
async def contact_submit(request: Request):
    form = await request.form()
    return Response(f"<html>Thanks: {form.get('message', '')}</html>", media_type="text/html")
