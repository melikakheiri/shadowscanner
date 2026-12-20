from fastapi import FastAPI, Request, Response

app = FastAPI(title="SHADOWSCAN Local Test Target")


@app.get("/")
def index(request: Request, response: Response):
    # تنظیمات عمداً ناامن برای تست Header Analyzer
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"

    # کوکی عمداً ناامن برای تست Cookie Analyzer
    response.headers["Set-Cookie"] = "session=local-test; Path=/"

    # تنظیمات عمداً ناامن برای تست CORS Analyzer:
    # بازتاب هر Origin دلخواه همراه با اجازه ارسال Credentials
    origin = request.headers.get("origin")

    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Vary"] = "Origin"

    return {
        "message": "SHADOWSCAN controlled local test target",
        "purpose": "Local analyzer validation only",
    }