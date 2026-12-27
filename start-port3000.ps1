# ShadowScanner — One-click starter on PORT 3000 (FastAPI itself serves dashboard + API on :3000)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Root) { $Root = (Get-Location).Path }
$BackendDir = Join-Path $Root "backend"

Write-Host "======================================================" -ForegroundColor Green
Write-Host "  ShadowScanner Launcher — PORT 3000 (FastAPI + API)  " -ForegroundColor Green
Write-Host "======================================================" -ForegroundColor Green

if (-not (Test-Path (Join-Path $BackendDir "main.py"))) {
    Write-Host "[ERROR] فایل main.py پیدا نشد! این اسکریپت باید در پوشه اصلی پروژه (کنار backend) باشد." -ForegroundColor Red
    Read-Host "برای بستن Enter را بزنید"
    exit 1
}

# 1) انتخاب پایتون
$VenvPy = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (Test-Path $VenvPy) {
    $Py = $VenvPy
    Write-Host "استفاده از پایتون محیط مجازی موجود: $Py" -ForegroundColor Cyan
} else {
    $Py = "python"
    $check = Get-Command python -ErrorAction SilentlyContinue
    if (-not $check) {
        $pyCmd = Get-Command py -ErrorAction SilentlyContinue
        if ($pyCmd) {
            & py -3.11 -m venv (Join-Path $BackendDir ".venv")
            $Py = $VenvPy
        } else {
            Write-Host "[ERROR] پایتون روی سیستم نصب نیست یا در PATH نیست. پایتون 3.11 یا 3.12 را نصب کنید." -ForegroundColor Red
            Read-Host "برای بستن Enter را بزنید"
            exit 1
        }
    }
}

# 2) چک کردن پکیج‌های پایتون
Push-Location $BackendDir
& $Py -c "import fastapi, uvicorn, asyncpg, sqlalchemy, alembic, httpx" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "در حال نصب وابستگی‌های پروژه (requirements.txt)..." -ForegroundColor Yellow
    & $Py -m pip install -r (Join-Path $BackendDir "requirements.txt")
}
Pop-Location

# 3) بالا آوردن دیتابیس و هدف لب با داکر (اگر داکر در دسترس است)
$dockerOk = $false
$dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
if ($dockerCmd) {
    docker info 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "در حال روشن کردن دیتابیس Postgres (پورت 5434) و هدف لب (پورت 18080) در داکر..." -ForegroundColor Cyan
        Push-Location $Root
        docker compose up -d postgres test-target
        Pop-Location
        $dockerOk = $true
        Start-Sleep -Seconds 3
    } else {
        Write-Host "هشدار: داکر نصب است ولی سرویس Docker Desktop روشن نیست." -ForegroundColor Yellow
    }
}

# 4) تنظیم آدرس دیتابیس برای اتصال از ویندوز به پورت 5434 (یا 5432 محلی)
if (-not $env:DATABASE_URL) {
    $db5434 = Test-NetConnection -ComputerName 127.0.0.1 -Port 5434 -InformationLevel Quiet -WarningAction SilentlyContinue
    if ($db5434) {
        $env:DATABASE_URL = "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5434/shadowscan"
        Write-Host "اتصال دیتابیس تنظیم شد روی localhost:5434/shadowscan" -ForegroundColor Green
    } else {
        $db5432 = Test-NetConnection -ComputerName 127.0.0.1 -Port 5432 -InformationLevel Quiet -WarningAction SilentlyContinue
        if ($db5432) {
            $env:DATABASE_URL = "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5432/shadowscan"
            Write-Host "دیتابیس محلی روی پورت 5432 پیدا شد." -ForegroundColor Green
        } else {
            Write-Host "هشدار مهم: هیچ دیتابیس PostgreSQL روی پورت‌های 5434 یا 5432 پیدا نشد!" -ForegroundColor Red
            Write-Host "لطفاً Docker Desktop را روشن کنید و این اسکریپت را دوباره اجرا کنید (یا دیتابیس محلی را استارت کنید)." -ForegroundColor Yellow
        }
    }
}

$env:API_KEY = ""
$env:CORS_ORIGINS = "http://localhost:3000,http://127.0.0.1:3000,http://localhost:8000,http://127.0.0.1:8000"

# 5) آزاد کردن پورت ۳۰۰۰ از Live Server یا پروسه قبلی تا خود FastAPI روی ۳۰۰۰ بنشیند
$listeners = Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue
if ($listeners) {
    $pids = $listeners | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($procId in $pids) {
        $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($p) {
            Write-Host "پورت ۳۰۰۰ را از پروسه $($p.ProcessName) (PID: $procId) آزاد می‌کنم..." -ForegroundColor Yellow
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 1
}

Write-Host ""
Write-Host "سرور FastAPI و داشبورد واقعی روی پورت ۳۰۰۰ در حال اجرا هستند:" -ForegroundColor Green
Write-Host "   Dashboard : http://127.0.0.1:3000/dashboard/" -ForegroundColor Cyan
Write-Host "   همچنین   : http://127.0.0.1:3000/backend/static/dashboard/" -ForegroundColor Cyan
Write-Host "   API Docs  : http://127.0.0.1:3000/docs" -ForegroundColor Cyan
Write-Host "   Health    : http://127.0.0.1:3000/api/health" -ForegroundColor Cyan
Write-Host "برای توقف سرور کلیدهای Ctrl + C را بزنید." -ForegroundColor Yellow
Write-Host ""

# باز کردن خودکار مرورگر پس از چند ثانیه
Start-Process cmd.exe -ArgumentList '/c timeout /t 4 >nul && start "" "http://127.0.0.1:3000/dashboard/"' -WindowStyle Hidden

Push-Location $BackendDir
& $Py -m uvicorn main:app --host 127.0.0.1 --port 3000
Pop-Location
