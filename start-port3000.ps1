# ShadowScanner — One-click starter on PORT 3000 (runs run_local.py: FastAPI + Dashboard + API + Embedded DB fallback)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Root) { $Root = (Get-Location).Path }

$VenvPy = Join-Path $Root "backend\.venv\Scripts\python.exe"
$Py = if (Test-Path $VenvPy) { $VenvPy } else { "python" }

Write-Host "Starting ShadowScanner on PORT 3000 via run_local.py..." -ForegroundColor Green
& $Py (Join-Path $Root "run_local.py") --port 3000
