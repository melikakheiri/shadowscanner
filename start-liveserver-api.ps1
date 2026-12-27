# ShadowScanner — API helper on PORT 8010 for Live Server on PORT 3000 (auto DB via pgserver if needed)
$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Root) { $Root = (Get-Location).Path }

$VenvPy = Join-Path $Root "backend\.venv\Scripts\python.exe"
$Py = if (Test-Path $VenvPy) { $VenvPy } else { "python" }

Write-Host "Starting ShadowScanner API on PORT 8010 (for Live Server on PORT 3000)..." -ForegroundColor Green
& $Py (Join-Path $Root "run_local.py") --port 8010 --no-browser
