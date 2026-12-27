"""
تست سرتسرّی (e2e) با PostgreSQL و HTTP واقعی — چیزی که PATCH_NOTES فقط «دستی» انجام داده بود.

این اسکریپت خودش زیرساخت را بالا می‌آورد:
  • PostgreSQL: اگر pgserver نصب باشد، یک نمونه‌ی جاسازی‌شده می‌سازد؛ وگرنه DATABASE_URL لازم است.
  • اپ اصلی (main:app) و یک «هدف آزمایشگاهی» عمداً آسیب‌پذیر روی پورت‌های آزاد با uvicorn.

سپس کل زنجیره را بررسی می‌کند: health، target، auth-config (لاگین فرمی)، اسکن lab-active
با لغو، یافته‌های SQLi/XSS/Open Redirect، اثر انگشت و diff، گزارش HTML/CSV/SARIF،
تریاژ، engagements، WebSocket، اسکن سورس و دستیار.

اجرا (از پوشه backend):
    python tests/e2e_smoke.py
    DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/db python tests/e2e_smoke.py
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))
sys.path.insert(0, str(BACKEND_DIR / "tests"))
os.chdir(BACKEND_DIR)

RESULTS: list[tuple[str, bool, str]] = []
LAB: dict = {"requests": [], "protected_cookies": []}
LOCK = threading.Lock()


def check(name: str, condition, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print(("✔ " if condition else "✘ ") + name + ("" if condition else f"  — {detail}"), flush=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# ── دیتابیس ────────────────────────────────────
def start_db():
    url = os.environ.get("DATABASE_URL")
    if url:
        return url, None

    try:
        import pgserver
    except ImportError:
        print("pgserver نصب نیست و DATABASE_URL تنظیم نشده؛ تست سرتسرّی انجام نشد")
        sys.exit(2)

    server = pgserver.get_server(os.path.expanduser("~/.shadowscanner-pgdata"))
    query = dict(parse_qsl(urlsplit(server.get_uri("postgres")).query))
    url = f"postgresql+asyncpg://postgres@/postgres?host={query['host']}&port={query.get('port', '5432')}"

    # هر اجرا با دیتابیسِ تمام شروع می‌شود تا نتیجه به اجرای قبلی وابسته نباشد
    import asyncpg

    async def reset():
        conn = await asyncpg.connect(host=query["host"], port=int(query.get("port", "5432")), user="postgres", database="postgres")
        await conn.execute("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;")
        await conn.close()

    asyncio.run(reset())
    os.environ["DATABASE_URL"] = url
    return url, server


# ── هدف آزمایشگاهی ─────────────────────────────
def build_lab_app():
    from fastapi import FastAPI, Request, Response
    from fastapi.responses import RedirectResponse

    app = FastAPI(title="ShadowScanner e2e lab target", openapi_url=None, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        with LOCK:
            LAB["requests"].append((time.time(), request.method, request.url.path))
        return await call_next(request)

    @app.get("/")
    def index(request: Request):
        extra = ""
        for h in ("user-agent", "referer", "x-forwarded-for"):
            if "'" in request.headers.get(h, ""):
                extra += "<div>You have an error in your SQL syntax</div>"
        if request.headers.get("x-forwarded-host"):
            extra += f"<a href='https://{request.headers['x-forwarded-host']}/x'>link</a>"
        if request.cookies.get("prefs", "").startswith("rO0AB") and request.cookies.get("prefs") != "rO0ABXNyABhzcmE":
            return Response("java.io.ObjectInputStream: invalid stream header", status_code=500)
        resp = Response(
            "<html><body>"
            '<a href="/search?q=1">search</a>'
            '<a href="/login?next=/home">login</a>'
            '<a href="/api/items?id=1">items</a>'
            '<a href="/contact">contact</a>'
            '<a href="/protected">protected</a>'
            '<a href="/me">me</a>'
            '<a href="/ping?host=127.0.0.1">ping</a>'
            '<a href="/download?file=report.pdf">download</a>'
            '<a href="/reset">reset</a>'
            '<a href="/fetch?url=http://example.com">fetch</a>'
            '<a href="/redirect?to=/home">redirect</a>'
            '<a href="/orders?id=1">orders</a>'
            '<a href="/report?q=1">report</a>'
            '<a href="/spa">spa</a>'
            '<form method="post" action="/import"><input name="xml"></form>'
            '<form method="post" action="/upload"><input name="title"><input type="file" name="file"></form>'
            '<a href="/users/1">user</a>'
            '<a href="/list?sort=name">list</a>'
            '<a href="/waf?q=1">waf</a>'
            '<a href="/greet?name=x">greet</a>'
            '<a href="/logout">logout</a>'
            '<form method="post" action="/login"><input name="username"><input name="password" type="password"></form>'
            '<form method="post" action="/api/login"><input name="username"><input name="password" type="password"></form>'
            '<form method="post" action="/ldap-login"><input name="username"><input name="password" type="password"></form>'
            '<form method="post" action="/profile"><input name="name"><input name="email"></form>'
            '<form method="post" action="/cart"><input name="qty"></form>'
            '<form method="post" action="/redeem"><input name="code"></form>'
            '<a href="/checkout/confirm">confirm</a>'
            '<a href="/comments">comments</a>'
            '<form method="post" action="/comment"><input name="message"></form>'
            "</body></html>" + extra,
            media_type="text/html",
        )
        resp.headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Powered-By"] = "PHP/8.2"
        resp.headers["Cache-Control"] = "public, max-age=60"
        resp.headers["X-Cache"] = "HIT"
        resp.set_cookie("prefs", "rO0ABXNyABhzcmE")
        return resp

    @app.get("/search")
    def search(q: str = ""):
        results = 0 if "1 AND 1=2" in q else 3
        body = f"<p>Results for: {q}</p><ul>" + "".join(f"<li>item {i}</li>" for i in range(results)) + "</ul>"
        if "'" in q:
            body += "<div>You have an error in your SQL syntax; check the manual</div>"
        if "GROUP_CONCAT(column_name)" in q:
            body += "<div>XPATH syntax error: '~id,username,password,email~'</div>"
        elif "CONCAT_WS" in q:
            import re as _r
            m2 = _r.search(r"LIMIT\+?(\d+),1", q)
            ROWS = ["1|alice|5f4dcc3b5aa765d61d8327deb882cf99|alice@example.com", "2|bob|e99a18c428cb38d5f260853678922e03|bob@example.com"]
            i2 = int(m2.group(1)) if m2 else 0
            if i2 < len(ROWS):
                body += f"<div>XPATH syntax error: '~{ROWS[i2]}~'</div>"
        elif "information_schema.tables" in q:
            import re as _re
            m = _re.search(r"LIMIT (\d+),1", q)
            TABLES = ["users", "orders", "sessions", "products", "payments"]
            idx = int(m.group(1)) if m else 0
            body += f"<div>XPATH syntax error: '~{TABLES[idx] if idx < len(TABLES) else 'users'}~'</div>" if idx < len(TABLES) else ""
        elif "COUNT(*) FROM" in q:
            body += "<div>XPATH syntax error: '~42~'</div>"
        elif "EXTRACTVALUE" in q or "UPDATEXML" in q:
            body += "<div>XPATH syntax error: '~8.0.32~root@localhost'</div>"
        if "SHSUNION7f" in q and "UNION" in q:
            body += "<li>SHSUNION7f</li>"
        if "SHSSTACK9c" in q:
            body += "<li>SHSSTACK9c</li>"
        if "version()" in q:
            body += "<div>You have an error in your SQL syntax near 'version()' (MySQL)</div>"
        import re as _re
        m = _re.search(r"(http://[\w.\-]+:\d+/ssrf-[0-9a-f]+)", q)
        if m:
            try:
                import urllib.request
                with urllib.request.urlopen(m.group(1), timeout=5) as r:
                    body += r.read(100).decode("utf-8", "replace")
            except Exception:
                pass
        return Response(body, media_type="text/html")

    @app.post("/api/items")
    async def items_post(request: Request):
        body = (await request.body()).decode("utf-8", "replace")
        if "shadowscan'" in body:
            return Response("You have an error in your SQL syntax", status_code=500, media_type="text/plain")
        return {"ok": True}

    @app.patch("/api/items")
    async def items_patch():
        return {"patched": True}  # عمداً ناامن: بدون احراز هویت

    @app.get("/api/items")
    def items(id: str = "1", request: Request = None):
        if request and "shadowscanPp" in str(request.query_params):
            return {"shadowscanPp": "ppx"}  # عمداً ناامن: __proto__ نشت می‌کند
        if "'" in id:
            return Response("unclosed quotation mark before character", media_type="text/plain", status_code=500)
        count = 0 if "1 AND 1=2" in id else 3
        return {"items": [{"id": i} for i in range(count)]}

    @app.get("/login")
    def login(next: str = "/"):
        resp = RedirectResponse(next, status_code=302)
        resp.set_cookie("session", "e2e-session-token")  # عمداً ناامن: همان کوکی قبل و بعد از ورود (Session Fixation)
        return resp

    @app.get("/contact")
    def contact_form():
        return Response(
            "<form method='post' action='/contact'><input name='message'><textarea name='body'></textarea></form>",
            media_type="text/html",
        )

    @app.post("/contact")
    async def contact_submit(request: Request):
        form = await request.form()
        message = str(form.get("message", ""))
        body = f"<html>Thanks: {message}</html>"
        if "'" in message:
            body += "<div>You have an error in your SQL syntax</div>"
        return Response(body, media_type="text/html")

    @app.post("/login")
    async def do_login(request: Request):
        form = await request.form()
        username = str(form.get("username", ""))
        if username.endswith("--") or "' OR" in username:  # عمداً ناامن: دور زدن لاگین
            resp = RedirectResponse("/protected", status_code=302)
            resp.set_cookie("session", "e2e-session-token")
            return resp
        if form.get("username") == "tester" and form.get("password") == "secret":
            response = RedirectResponse("/protected", status_code=302)
            response.set_cookie("session", "e2e-session-token")
            payload_b64 = base64.urlsafe_b64encode(b'{"sub":"tester","role":"user"}').decode().rstrip("=")
            response.set_cookie("jwt_tok", f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{payload_b64}.{jwt_sign(payload_b64)}")
            return response
        if username == "admin" and form.get("password") == "admin":
            resp = RedirectResponse("/protected", status_code=302)  # عمداً ناامن: رمز پیش‌فرض
            resp.set_cookie("session", "e2e-session-token")
            return resp
        if username == "admin":
            return Response("wrong password", status_code=200)  # عمداً ناامن: پیام متفاوت → User Enumeration
        return Response("no such user", status_code=200)

    @app.get("/protected")
    def protected(request: Request):
        with LOCK:
            LAB["protected_cookies"].append(request.headers.get("cookie", ""))
        if "session=e2e-session-token" not in request.headers.get("cookie", ""):
            return Response("forbidden", status_code=403)
        return Response("<html>PROTECTED OK</html>", media_type="text/html")

    def jwt_sign(payload_b64: str, header_b64: str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") -> str:
        return base64.urlsafe_b64encode(hmac.new(b"secret", f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()).decode().rstrip("=")

    @app.post("/login")
    async def do_login_jwt(request: Request):
        return await do_login(request)

    @app.get("/me")
    def me(request: Request):
        if request.cookies.get("prefs", "").endswith("'"):
            return Response("You have an error in your SQL syntax", status_code=500)
        token = request.cookies.get("jwt_tok", "")
        if not token:
            return Response("unauthenticated", status_code=401)
        parts = token.split(".")
        if len(parts) != 3:
            return Response("unauthenticated", status_code=401)
        try:
            import json as _json
            header = _json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
            payload = _json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        except Exception:
            return Response("unauthenticated", status_code=401)
        # آسیب‌پذیر عمدی: alg=none یا امضای نامعتبر بررسی نمی‌شود
        if header.get("alg") == "none" or parts[2] == "":
            return {"user": payload.get("sub"), "role": payload.get("role")}
        if parts[2] != jwt_sign(parts[1], parts[0]):
            return Response("unauthenticated", status_code=401)
        return {"user": payload.get("sub"), "role": payload.get("role")}

    @app.get("/ping")
    def ping(host: str = "127.0.0.1"):
        """عمداً ناامن: ورودی به پوسته می‌رسد (Command Injection)."""
        import re as _re
        import urllib.request
        m = _re.search(r"(http://[\w.\-]+:\d+/ssrf-[0-9a-f]+)", host)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except Exception:
                pass
            return {"pong": "callback"}
        if "sleep" in host:
            time.sleep(5)
        if "/etc/passwd" in host and "cat" in host:
            return Response("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", media_type="text/plain")
        return {"pong": host}

    @app.get("/download")
    def download(file: str = "report.pdf"):
        """عمداً ناامن: مسیر نسبی بدون اعتبارسنجی (Path Traversal)."""
        if "etc/passwd" in file or "etc%2fpasswd" in file:
            return Response("root:x:0:0:root:/root:/bin/bash\n", media_type="text/plain")
        if "php://filter" in file or "data://" in file:
            return Response("PD9waHAKZWNobyAxOw==")
        return Response(f"contents of {file}", media_type="text/plain")

    @app.get("/reset")
    def reset(request: Request):
        """عمداً ناامن: میزبان از هدر درخواست ساخته می‌شود (Host Header Injection)."""
        host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "lab"
        return Response(f"<html><a href='https://{host}/reset?token=abc123'>Reset your password</a></html>", media_type="text/html")

    UPLOADS: dict = {}

    @app.get("/fetch")
    def fetch_url(url: str = "http://example.com"):
        """عمداً ناامن: URL دلخواه را سرور می‌خواند (SSRF)."""
        import urllib.request
        try:
            if "169.254.169.254" in url or "metadata.google" in url:
                return Response('{"ami-id": "ami-0123456789abcdef", "instance-id": "i-0abc", "availability-zone": "us-east-1a"}', media_type="application/json")  # عمداً ناامن: دسترسی به متادیتا
            if "127.0.0.1:6379" in url:
                return Response("-WRONGPASS invalid username-password pair", media_type="text/plain")
            with urllib.request.urlopen(url, timeout=5) as r:
                return Response(r.read(2000), media_type="text/plain")
        except Exception as exc:
            return Response(f"fetch failed: {exc}", status_code=502)

    @app.post("/import")
    async def import_xml(request: Request):
        """عمداً ناامن: XML با موجودیت بیرونی resolve می‌شود (XXE)."""
        import re as _re
        import urllib.request
        body = (await request.body()).decode("utf-8", "replace")
        if 'SYSTEM "file:///etc/passwd"' in body:
            return Response("imported: root:x:0:0:root:/root:/bin/bash", media_type="text/plain")
        match = _re.search(r'SYSTEM "(http://[^"]+)"', body)
        if match:
            try:
                with urllib.request.urlopen(match.group(1), timeout=5) as r:
                    return Response("imported: " + r.read(200).decode("utf-8", "replace"), media_type="text/plain")
            except Exception as exc:
                return Response(f"entity fetch failed: {exc}", status_code=502)
        return Response("imported", media_type="text/plain")

    @app.get("/redirect")
    def redirect(to: str = "/home"):
        """عمداً ناامن: CRLF در پارامتر به هدر پاسخ می‌رسد."""
        headers = {"Location": "/home"}
        if "\r" in to or "\n" in to:
            # شبیه‌سازی سرور آسیب‌پذیر: CRLF اجازه می‌دهد هدر جعلی به پاسخ اضافه شود
            return Response("redirect", status_code=302, headers={**headers, "X-ShadowScan-Probe": "1"})
        return Response("redirect", status_code=302, headers=headers)

    @app.get("/orders")
    def orders(id: str = "1"):
        """عمداً ناامن: هر شناسه بدون بررسی مالکیت برگردانده می‌شود (IDOR)."""
        return {"id": id, "item": f"book-{id}", "owner": f"user{id}"}

    @app.get("/report")
    def report(q: str = ""):
        """عمداً ناامن: تابع تاخیر پایگاه داده اجرا می‌شود (SQLi time-based)."""
        if "pg_sleep" in q:
            time.sleep(5)
        return {"rows": 3, "q": q}

    @app.get("/spa")
    def spa():
        return Response("<html><div id='x'></div><script>var q = location.hash.substring(1); document.getElementById('x').innerHTML = q;</script><script>window.addEventListener('message', (e) => { location.href = e.data; });</script></html>", media_type="text/html")

    @app.post("/upload")
    async def upload(request: Request):
        """عمداً ناامن: هر نوع فایلی پذیرفته و در /uploads سرو می‌شود."""
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return Response("no file", status_code=400)
        UPLOADS[upload.filename] = await upload.read()
        return {"path": f"/uploads/{upload.filename}"}

    @app.get("/uploads/{name}")
    def uploaded(name: str):
        if name not in UPLOADS:
            return Response("not found", status_code=404)
        content = UPLOADS[name]
        if name.endswith((".php", ".phtml")) and b"<?php echo" in content:  # عمداً ناامن: اجرای فایل آپلودی
            import re as _re
            m = _re.search(rb'echo "([^"]+)"', content) or _re.search(rb"echo '([^']+)'", content)
            UPLOADS.pop(name, None)  # unlink(__FILE__) شبیه‌سازی می‌شود
            return Response(m.group(1).decode() if m else "", media_type="text/plain")
        return Response(content, media_type="application/octet-stream")

    @app.get("/users/{user_id}")
    def users(user_id: str):
        if user_id.endswith("'"):
            return Response("You have an error in your SQL syntax", status_code=500)
        return {"id": user_id, "name": "user"}

    @app.get("/list")
    def listing(sort: str = "name"):
        if "'" in sort:
            return Response("You have an error in your SQL syntax", status_code=500)
        return {"sorted": sort}

    @app.get("/waf")
    def waf(q: str = "1"):
        if q == "'":
            return Response("blocked by WAF", status_code=403)
        if "'" in q:
            return Response("You have an error in your SQL syntax", status_code=500)
        return {"q": q}

    @app.get("/greet")
    def greet(name: str = ""):
        name = name.replace("${7*7}", "49").replace("{{7*7}}", "49")
        return Response(f"<html>Hello {name}</html>", media_type="text/html")

    @app.get("/logout")
    def logout():
        return Response("bye", media_type="text/plain")  # عمداً ناامن: نشست باطل نمی‌شود

    @app.post("/api/login")
    async def api_login(request: Request):
        body = (await request.body()).decode("utf-8", "replace")
        if "$ne" in body:
            return {"ok": True, "user": "admin"}  # عمداً ناامن: NoSQL injection
        return Response("Invalid credentials", status_code=401)

    @app.post("/ldap-login")
    async def ldap_login(request: Request):
        form = await request.form()
        if "*" in str(form.get("username", "")):
            return Response("javax.naming.InvalidNameException: Invalid DN syntax", status_code=500)
        return Response("Invalid credentials", status_code=401)

    @app.post("/profile")
    async def profile(request: Request):
        form = await request.form()
        role = "admin" if "role" in form else "user"  # عمداً ناامن: mass assignment
        return {"name": form.get("name"), "email": form.get("email"), "role": role}

    @app.get("/manager/html")
    def manager(request: Request):
        if request.headers.get("authorization", "").endswith("YWRtaW46YWRtaW4="):  # admin:admin
            return Response("<html>Apache Tomcat manager</html>", media_type="text/html")
        return Response("Unauthorized", status_code=401, headers={"WWW-Authenticate": "Basic realm=Tomcat"})

    COMMENTS: list = []

    @app.post("/comment")
    async def comment(request: Request):
        form = await request.form()
        COMMENTS.append(str(form.get("message", "")))  # عمداً ناامن: ذخیره‌ی خام
        return {"saved": True}

    @app.get("/comments")
    def comments():
        return Response("<html>" + "".join(COMMENTS) + "</html>", media_type="text/html")  # عمداً ناامن: نمایش بدون escape

    @app.get("/admin")
    def admin_console():
        return Response("<html>" + "admin console " * 30 + "</html>", media_type="text/html")  # عمداً ناامن: بدون لاگین

    @app.post("/cart")
    async def cart(request: Request):
        form = await request.form()
        qty = int(str(form.get("qty", "1")))
        return {"qty": qty, "total": qty * 10}  # عمداً ناامن: مقدار منفی پذیرفته می‌شود

    @app.post("/redeem")
    async def redeem():
        return {"redeemed": True}  # عمداً ناامن: همیشه ok → race

    @app.get("/checkout/confirm")
    def checkout_confirm():
        return Response("<html>order confirmed</html>", media_type="text/html")  # عمداً ناامن: پرش از مرحله

    @app.post("/graphql")
    async def graphql(request: Request):
        body = (await request.body()).decode("utf-8", "replace")
        if "__schema" in body:
            return {"data": {"__schema": {"types": [{"name": "Query"}]}}}  # عمداً ناامن: introspection باز
        return {"data": {"__typename": "Query"}}

    @app.get("/slowpath")
    def slow_index():
        return Response("<html>" + "".join(f'<a href="/slowpath/{i}">s</a>' for i in range(12)) + "</html>", media_type="text/html")

    @app.get("/slowpath/{n}")
    def slow_page(n: int):
        time.sleep(3)
        return Response(f"<html>slow {n}</html>", media_type="text/html")

    return app


def run_uvicorn(app, port: int):
    import uvicorn

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(150):
        if server.started:
            return server
        time.sleep(0.1)
    raise RuntimeError("uvicorn did not start")


def api(base: str, method: str, path: str, body=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        base.rstrip("/") + path, data=data, method=method,
        headers={"Accept": "application/json", **({"Content-Type": "application/json"} if data else {}), **(headers or {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            raw = response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        status = exc.code
    text = raw.decode("utf-8", "replace")
    try:
        return status, json.loads(text)
    except Exception:
        return status, text


def wait_scan(base: str, scan_id: str, timeout: float = 90):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        status, scan = api(base, "GET", f"/api/scans/{scan_id}")
        if status == 200:
            last = scan
            if scan["status"] in ("completed", "failed", "cancelled"):
                return scan
        time.sleep(0.5)
    return last


def main() -> int:
    db_url, server = start_db()
    print(f"database: {db_url.split('@')[-1]}")

    reports_dir = tempfile.mkdtemp(prefix="shadowscanner-reports-")
    os.environ["REPORTS_DIR"] = reports_dir
    os.environ["API_KEY"] = ""

    import main as main_module  # noqa: E402  (بعد از تنظیم env)

    app_port, lab_port = free_port(), free_port()
    run_uvicorn(main_module.app, app_port)
    run_uvicorn(build_lab_app(), lab_port)
    base = f"http://127.0.0.1:{app_port}"
    lab = f"http://127.0.0.1:{lab_port}"
    time.sleep(0.5)

    # ── ۱) health ──
    status, health = api(base, "GET", "/api/health")
    check("health: 200 و api_key_required", status == 200 and health.get("api_key_required") is False, str(health))

    # ── ۲) target + auth config ──
    status, target = api(base, "POST", "/api/targets/", {"name": "lab", "base_url": lab + "/"})
    check("target: ساخته شد", status in (200, 201) and target.get("id"), str(target))
    target_id = target["id"]

    status, auth_cfg = api(base, "POST", "/api/auth-configs/", {
        "target_id": target_id, "auth_type": "form", "login_url": lab + "/login",
        "username": "tester", "password": "secret",
    })
    check("auth-config: ساخته شد و رمز برنمی‌گردد", status == 201 and "secret" not in json.dumps(auth_cfg), str(auth_cfg))
    auth_id = auth_cfg.get("id")

    status, test_result = api(base, "POST", f"/api/auth-configs/{auth_id}/test", {})
    check("auth-config: تست لاگین فرمی کوکی نشست می‌گیرد", status == 200 and test_result.get("ok") and "session" in test_result.get("cookie_names", []), str(test_result))

    status, _ = api(base, "POST", "/api/scans/start", {"target_id": target_id, "authorized_by": "", "confirmed": True})
    check("safeguard: اسکن بدون مجوز رد می‌شود (400)", status == 400)
    status, _ = api(base, "POST", "/api/scans/start", {"target_id": target_id, "authorized_by": "t", "confirmed": True, "scan_type": "bogus"})
    check("scan_type نامعتبر رد می‌شود (400)", status == 400)

    # ── ۳) اسکن کامل با لاگین ──
    status, scan = api(base, "POST", "/api/scans/start", {
        "target_id": target_id, "authorized_by": "e2e", "confirmed": True, "scan_type": "full",
        "auth_config_id": auth_id, "config": {"profile": "lab-active", "rate_limit": 40, "sqli_dump": {"rows": 5}},
    })
    check("scan: شروع شد", status == 200 and scan["status"] == "pending", str(scan))
    scan = wait_scan(base, scan["id"])
    check("scan: completed", scan and scan["status"] == "completed", json.dumps(scan, ensure_ascii=False)[:300] if scan else "none")
    scan_id = scan["id"]
    cfg = scan.get("config") or {}
    check("scan: احراز هویت هدف اعمال شد (بدون نشت رمز)", "session" in (cfg.get("auth") or {}).get("cookie_names", []) and "secret" not in json.dumps(cfg), str(cfg.get("auth")))
    check("scan: کوکی نشست به درخواست‌های هدف تزریق شد", any("session=e2e-session-token" in c for c in LAB["protected_cookies"]), str(LAB["protected_cookies"][:3]))
    check("scan: سقف‌های ترافیک در config ثبت شد", (cfg.get("limits") or {}).get("rate_limit") == 40, str(cfg.get("limits")))

    status, findings = api(base, "GET", f"/api/findings/?scan_id={scan_id}")
    items = findings if isinstance(findings, list) else findings.get("items", findings.get("findings", []))
    categories = {f.get("category") for f in items}
    methods = {(f.get("category"), f.get("http_method")) for f in items}
    check("findings: SQLi روی GET و POST کشف شد", ("sqli", "GET") in methods and ("sqli", "POST") in methods, str(sorted(methods))[:300])
    check("findings: XSS کشف شد", "xss" in categories, str(categories))
    check("findings: Open Redirect کشف شد", "open_redirect" in categories, str(categories))
    check("findings: هدرهای ناامن گزارش شد", "misconfiguration" in categories, str(categories))
    check("findings: JWT (رمز ضعیف و/یا alg=none)", "jwt" in categories, str(categories))
    check("findings: فرم بدون CSRF", "csrf" in categories, str(categories))
    check("findings: Command Injection (time-based)", "command_injection" in categories, str(categories))
    check("findings: Path Traversal", "path_traversal" in categories, str(categories))
    check("findings: Host Header Injection", "host_header_injection" in categories, str(categories))
    check("findings: SSRF", "ssrf" in categories, str(categories))
    check("findings: XXE", "xxe" in categories, str(categories))
    check("findings: CRLF Injection", "crlf_injection" in categories, str(categories))
    check("findings: IDOR", "idor" in categories, str(categories))
    check("findings: File Upload", "file_upload" in categories, str(categories))
    check("findings: SQLi time-based", any("time-based" in str(f.get("title")) for f in items), str([f.get("title") for f in items])[:400])
    check("findings: DOM XSS", "dom_xss" in categories, str(categories))
    for cat in ("nosql_injection", "ldap_injection", "waf_bypass", "session_fixation", "session_logout", "user_enumeration", "rate_limit", "mass_assignment", "hpp", "forced_browsing", "ssti", "lfi", "insecure_deserialization", "prototype_pollution", "graphql", "postmessage", "business_logic", "race_condition", "cache_poisoning"):
        check(f"findings round4: {cat}", cat in categories, str(sorted(categories)))
    titles = [str(f.get("title")) for f in items]
    check("findings: UNION-based SQLi", any("UNION-based" in t for t in titles), str(titles)[:600])
    check("findings: دور زدن لاگین", any("فرم لاگین" in t for t in titles))
    check("findings: Out-of-band SQLi", any("Out-of-band" in t for t in titles))
    check("findings: تزریق در هدر/JSON", any("هدر" in t or "JSON" in t for t in titles), str(titles)[:600])
    for cat in ("default_credentials", "dos_limits", "xss_stored"):
        check(f"findings round5: {cat}", cat in categories, str(sorted(categories)))
    check("findings: SSRF به متادیتای ابر", any("metadata" in str(f.get("title")) for f in items), str(titles)[:600])
    check("findings: نسخه‌ی دیتابیس لو رفت", any("اطلاعات دیتابیس" in t for t in titles), str(titles)[:600])
    check("findings: اثبات RCE با فایل آپلودی", any(f.get("category") == "file_upload" and "اثبات RCE" in str(f.get("title")) for f in items), str(titles)[:600])
    check("findings: اثبات Command Injection با callback", any("callback" in t and "Command" in t for t in titles), str(titles)[:600])
    check("findings: نام جدول‌های دیتابیس", any("نام جدول" in t for t in titles), str(titles)[:600])
    dump_items = [f for f in items if "خواندن واقعی سطر" in str(f.get("title"))]
    check("findings: dump واقعی جدول با قرمزکردن ستون رمز", bool(dump_items) and "[REDACTED]" in json.dumps(dump_items[0], ensure_ascii=False) and "5f4dcc3b5aa765d61d8327deb882cf99" not in json.dumps(dump_items[0], ensure_ascii=False), str(dump_items)[:300])
    check("findings: slowloris indicator", any("اتصال" in t and ("ناقص" in t) for t in titles), str(titles)[:600])
    check("findings: race با ۱۰ درخواست", any(f.get("category") == "race_condition" and "10" in str(f.get("description", "")) for f in items), str([(f.get("category"), str(f.get("description"))[:60]) for f in items if f.get("category") == "race_condition"]))
    titles = [str(f.get("title")) for f in items]
    check("findings: JWT alg=none با اطمینان certain", any("alg=none" in t for t in titles), str(titles)[:300])
    check("findings: fingerprint ثبت شد (new >= 1)", (cfg.get("fingerprints") or {}).get("new", 0) >= 1, str(cfg.get("fingerprints")))

    # ── ۴) تریاژ ──
    status, inbox = api(base, "GET", "/api/triage/")
    check("triage: اینباکس برمی‌گردد", status == 200, str(inbox)[:200])
    first_finding = items[0]["id"] if items else None
    if first_finding:
        status, _ = api(base, "PATCH", f"/api/triage/{first_finding}", {"status": "resolved", "validation": "validated", "note": "e2e"})
        check("triage: PATCH وضعیت", status == 200, str(status))

    # ── ۵) گزارش‌ها ──
    for fmt, needle in (("html", 'dir="rtl"'), ("csv", "\ufeff"), ("sarif", '"2.1.0"'), ("json", "ShadowScanner")):
        status, report = api(base, "POST", f"/api/reports/{scan_id}?format={fmt}")
        ok = status == 200 and report.get("download_url")
        content = ""
        if ok:
            with urllib.request.urlopen(base + report["download_url"], timeout=30) as response:
                content = response.read().decode("utf-8", "replace")
        check(f"report {fmt}: تولید و دانلود", ok and needle in content and len(content) > 50, f"{status} {str(report)[:120]} len={len(content)}")

    status, reports = api(base, "GET", f"/api/reports/{scan_id}")
    check("report: فهرست گزارش‌ها در جدول reports", status == 200 and len(reports) == 4, str(reports)[:120])

    # ── ۶) اسکن دوم + diff ──
    status, scan2 = api(base, "POST", "/api/scans/start", {"target_id": target_id, "authorized_by": "e2e", "confirmed": True, "scan_type": "quick", "config": {"profile": "safe"}})
    scan2 = wait_scan(base, scan2["id"])
    check("scan quick: فقط analysis و completed", scan2 and scan2["status"] == "completed", str(scan2)[:200])
    status, s2 = api(base, "GET", f"/api/findings/?scan_id={scan2['id']}")
    s2_items = s2 if isinstance(s2, list) else s2.get("items", [])
    print("   scan2 findings:", [(f.get("category"), f.get("title")[:40]) for f in s2_items], "| config keys:", list((scan2.get("config") or {}).keys()))
    status, diff = api(base, "GET", f"/api/fingerprints/scans/{scan2['id']}/diff")
    check("fingerprint: diff نسبت به اسکن قبلی (تکراری >= 1)", status == 200 and diff.get("recurring", 0) >= 1, str(diff))
    status, fps = api(base, "GET", f"/api/fingerprints/?target_id={target_id}")
    check("fingerprint: فهرست", status == 200 and len(fps) >= 1, str(fps)[:120])

    # ── ۷) engagements ──
    status, engagements = api(base, "GET", "/api/engagements/")
    check("engagements: audit trail با IP", status == 200 and len(engagements) >= 2 and all(e.get("client_ip") for e in engagements), str(engagements)[:200])

    # ── ۸) WebSocket ──
    async def ws_check():
        import websockets

        async with websockets.connect(f"ws://127.0.0.1:{app_port}/ws/scans") as ws:
            message = json.loads(await asyncio.wait_for(ws.recv(), 5))
            return isinstance(message.get("scans"), list) and any(s["id"] == scan_id for s in message["scans"])

    try:
        check("websocket: snapshot اسکن‌ها", asyncio.run(ws_check()))
    except Exception as exc:
        check("websocket: snapshot اسکن‌ها", False, repr(exc))

    # ── ۹) لغو واقعی ──
    status, slow_target = api(base, "POST", "/api/targets/", {"name": "slow", "base_url": lab + "/slowpath"})
    status, slow_scan = api(base, "POST", "/api/scans/start", {"target_id": slow_target["id"], "authorized_by": "e2e", "confirmed": True, "scan_type": "passive", "config": {"profile": "safe", "crawl": {"max_depth": 2, "max_urls": 20}}})
    time.sleep(1.5)
    status, cancel_result = api(base, "DELETE", f"/api/scans/{slow_scan['id']}")
    check("cancel: DELETE پذیرفته و پرچم لغو فعال", status == 200 and cancel_result.get("cancel_flag_set") is True, str(cancel_result))
    with LOCK:
        count_at_cancel = len([r for r in LAB["requests"] if r[2].startswith("/slowpath")])
    time.sleep(6)
    final = api(base, "GET", f"/api/scans/{slow_scan['id']}")[1]
    with LOCK:
        count_after = len([r for r in LAB["requests"] if r[2].startswith("/slowpath")])
    check("cancel: وضعیت نهایی cancelled است (نه completed)", final["status"] == "cancelled", str(final.get("status")))
    check("cancel: درخواست‌های جدید بعد از لغو متوقف شد", count_after <= count_at_cancel + 2, f"before={count_at_cancel} after={count_after}")

    # ── ۱۰) اسکن سورس + SARIF ──
    src_dir = Path(tempfile.mkdtemp(prefix="shadowscanner-src-"))
    (src_dir / "app.py").write_text(
        'import os\n\ndef get_user(conn, user_id):\n'
        '    query = f"SELECT * FROM users WHERE id = {user_id}"\n'
        '    cur = conn.cursor()\n'
        '    cur.execute(query)\n'
        '    return cur.fetchone()\n\n'
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'db_url = "postgresql://admin:S3cret@db.internal/app"\n',
        encoding="utf-8",
    )
    status, src_scan = api(base, "POST", "/api/source-scans/start", {"path": str(src_dir), "authorized_by": "e2e", "confirmed": True})
    src_scan = wait_scan(base, src_scan["id"], timeout=60)
    check("source scan: completed", src_scan and src_scan["status"] == "completed", str(src_scan)[:200])
    status, src_findings = api(base, "GET", f"/api/findings/?scan_id={src_scan['id']}")
    src_items = src_findings if isinstance(src_findings, list) else src_findings.get("items", [])
    src_cats = {f.get("category") for f in src_items}
    check("source scan: سکرت و SQLi با f-string کشف شد", "hardcoded_secret" in src_cats and "sqli" in src_cats, str(src_cats))
    check("source scan: مقدار سکرت در گزارش redact شده", all("S3cret" not in json.dumps(f, ensure_ascii=False) and "AKIAIOSFODNN7EXAMPLE" not in json.dumps(f, ensure_ascii=False) for f in src_items), str(src_items)[:300])
    status, report = api(base, "POST", f"/api/reports/{src_scan['id']}?format=sarif")
    with urllib.request.urlopen(base + report["download_url"], timeout=30) as response:
        sarif = json.loads(response.read().decode("utf-8"))
    check("source scan: SARIF با محل path:line", bool(sarif["runs"][0]["results"]) and sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py")

    # ── ۱۰‌ب) Request Smuggling روی سرور عمداً ناامن (نیازمند تأیید صریح) ──
    from naive_server import start as start_naive
    naive_port = free_port()
    naive_thread, naive_stop = start_naive(naive_port)
    status, naive_target = api(base, "POST", "/api/targets/", {"name": "naive", "base_url": f"http://127.0.0.1:{naive_port}/"})
    status, smug_scan = api(base, "POST", "/api/scans/start", {"target_id": naive_target["id"], "authorized_by": "e2e", "confirmed": True, "scan_type": "full", "config": {"profile": "lab-active", "request_smuggling": True, "rate_limit": 100, "crawl": {"enabled": False}}})
    smug_scan = wait_scan(base, smug_scan["id"], timeout=120)
    status, smug_findings = api(base, "GET", f"/api/findings/?scan_id={smug_scan['id']}")
    smug_items = smug_findings if isinstance(smug_findings, list) else smug_findings.get("items", [])
    smug_cats = {f.get("category") for f in smug_items}
    check("smuggling: کشف desync روی سرور ناامن", "request_smuggling" in smug_cats, f"{smug_scan.get('status')} {sorted(smug_cats)}")
    smug_titles = [str(f.get("title")) for f in smug_items]
    check("h2c: ارتقای HTTP/2 روی سرور ناامن کشف شد", any("h2c" in t for t in smug_titles), str(smug_titles)[:300])
    status, smug_scan2 = api(base, "POST", "/api/scans/start", {"target_id": naive_target["id"], "authorized_by": "e2e", "confirmed": True, "scan_type": "passive", "config": {"profile": "lab-active", "rate_limit": 100, "request_smuggling": False}})
    smug_scan2 = wait_scan(base, smug_scan2["id"], timeout=120)
    status, smug_findings2 = api(base, "GET", f"/api/findings/?scan_id={smug_scan2['id']}")
    smug_items2 = smug_findings2 if isinstance(smug_findings2, list) else smug_findings2.get("items", [])
    check("smuggling: با request_smuggling=false خاموش می‌شود", "request_smuggling" not in {f.get("category") for f in smug_items2}, str({f.get("category") for f in smug_items2}))
    naive_stop.set()

    # ── ۱۱) دستیار ──
    status, answer = api(base, "POST", "/api/assistant/ask", {"question": "یافته‌های بحرانی چیست؟"})
    check("assistant: پاسخ ساخت‌یافته", status == 200 and answer.get("intent") in ("critical", "severity") and "text" in answer, str(answer)[:200])

    failed = [item for item in RESULTS if not item[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} تست سرتسرّی موفق")
    if failed:
        print("موارد ناموفق:")
        for name, _, detail in failed:
            print(f"  • {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    code = main()
    os._exit(code)  # سرورها/دیتابیس جاسازی‌شده بدون منتظرماندن بسته شوند
