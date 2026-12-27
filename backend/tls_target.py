from fastapi import FastAPI, Response

app = FastAPI(title="SHADOWSCAN Local HTTPS Test Target")


@app.get("/")
def index(response: Response):
    # هدرهای امن تا یافته‌های Header Analyzer جدا از یافته‌های TLS باشند
    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    # عمداً هیچ Cookie یا CORS ای تنظیم نمی‌کنیم
    return {
        "message": "SHADOWSCAN controlled HTTPS test target",
        "purpose": "TLS analyzer validation only",
    }
