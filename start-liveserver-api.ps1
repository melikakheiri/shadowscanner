# ShadowScanner — Backend API helper on PORT 8010 (برای استفاده هم‌زمان با Live Server روی پورت ۳۰۰۰)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Root) { $Root = (Get-Location).Path }
$BackendDir = Join-Path $Root "backend"

Write-Host "اجرای بک‌اند پایتون روی پورت 8010 برای Live Server پورت ۳۰۰۰..." -ForegroundColor Green

Push-Location $Root
docker compose up -d postgres test-target 2>$null
Pop-Location
Start-Sleep -Seconds 3

$VenvPy = Join-Path $BackendDir ".venv\Scripts\python.exe"
$Py = if (Test-Path $VenvPy) { $VenvPy } else { "python" }

$env:DATABASE_URL = "postgresql+asyncpg://shadowscan:shadowscan123@localhost:5434/shadowscan"
$env:API_KEY = ""
$env:CORS_ORIGINS = "http://127.0.0.1:3000,http://localhost:3000,http://127.0.0.1:8000,http://localhost:8000"

Write-Host "اکنون آدرس http://127.0.0.1:3000/backend/static/dashboard/ را با Ctrl+F5 در مرورگر باز کنید." -ForegroundColor Cyan
Write-Host "داشبورد اصلاح‌شده به صورت خودکار این بک‌اند روی پورت 8010 را پیدا و به آن وصل می‌شود!" -ForegroundColor Green

Push-Location $BackendDir
& $Py -m uvicorn main:app --host 127.0.0.1 --port 8010
Pop-Location
