# Live run for real domains (e.g. akm.az): real DNS, live TXT verification, live lookalike checks.
#
#   powershell -ExecutionPolicy Bypass -File scripts\live.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\live.ps1 -CtDomains "akm.az,example.az" -Port 8000
#
# Unlike demo.ps1 this script NEVER resets its database (live.db by default), so a domain's TXT
# verification value stays the same across restarts. On the very first start the app prints a one-time
# admin password; you must change it on first login. Certificate Transparency (crt.sh) is used only
# for the domains in -CtDomains, and only after they are verified. Ctrl+C stops the server.

param(
    [int]$Port = 8000,
    [string]$DbName = "live.db",
    [string]$CtDomains = "akm.az"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
Set-Location $Root
if (-not (Test-Path $Py)) { Write-Host "missing $Py - create the .venv first" -ForegroundColor Red; exit 1 }
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
    Write-Host "port $Port is in use - stop that server or pass -Port" -ForegroundColor Red; exit 1
}

$env:FAILSAFE_DEMO_MODE = "0"                     # real verification only, no seeded domains
$env:FAILSAFE_OFFLINE = "0"                       # real DNS lookups
$env:FAILSAFE_DB_PATH = Join-Path $Root $DbName   # kept between runs (never reset here)
$env:FAILSAFE_LOOKALIKE_CT_PROVIDER = "crtsh"
$env:FAILSAFE_LOOKALIKE_CT_DOMAINS = $CtDomains

Write-Host "live mode: FAILSAFE_OFFLINE=0  FAILSAFE_DEMO_MODE=0  FAILSAFE_DB_PATH=$($env:FAILSAFE_DB_PATH)"
Write-Host "certificate transparency (crt.sh) for: $CtDomains"
Write-Host ""
Write-Host "Steps:" -ForegroundColor Cyan
Write-Host "  1. open http://127.0.0.1:$Port/login (first start: use the one-time admin password printed below)"
Write-Host "  2. Domains -> add the domain -> copy the TXT record it shows (_failsafe-verify.<domain>)"
Write-Host "  3. after the record is published: Verify now -> Verified"
Write-Host "  4. Lookalike domains -> pick the domain -> Scan now"
Write-Host ""

$ErrorActionPreference = "Continue"
& $Py -m uvicorn app.main:app --host 127.0.0.1 --port $Port
