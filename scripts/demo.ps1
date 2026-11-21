# One-command stage demo: offline data, separate demo database, seeded state, server on 8765.
#
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
#
# Safe to run repeatedly: demo.db is rebuilt from scratch on every run, so seeded data never
# duplicates, and the real failsafe.db is never touched. Ctrl+C stops the server.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
$Port = 8765
$Base = "http://127.0.0.1:$Port"
$DemoDb = Join-Path $Root "demo.db"

Set-Location $Root
if (-not (Test-Path $Py)) { Write-Host "missing $Py - create the .venv first" -ForegroundColor Red; exit 1 }

# 1. Environment for the stage run (this process and the server it starts)
$env:FAILSAFE_OFFLINE = "1"              # cached DNS + cached lookalikes, no live lookups
$env:FAILSAFE_MONITOR_INTERVAL = "10"    # watches re-run every 10 s (from the cache)
$env:FAILSAFE_DB_PATH = $DemoDb          # stage data stays out of failsafe.db
Write-Host "FAILSAFE_OFFLINE=1  FAILSAFE_MONITOR_INTERVAL=10  FAILSAFE_DB_PATH=$DemoDb"

# 2. Stop whatever is serving port 8765 (uvicorn --reload runs a reloader parent plus a worker)
$owners = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty OwningProcess -Unique)
if ($owners.Count -eq 0) {
    Write-Host "port $Port is free"
} else {
    # The listening socket can be held by the owner, its uvicorn launcher, or a --reload worker
    # child (which keeps the socket even after its parent is gone), so stop the whole tree.
    $all = @(Get-CimInstance Win32_Process)
    $kill = New-Object System.Collections.Generic.List[int]
    foreach ($procId in $owners) {
        $kill.Add([int]$procId)
        $p = $all | Where-Object { $_.ProcessId -eq $procId }
        if ($p) {
            $parent = $all | Where-Object { $_.ProcessId -eq $p.ParentProcessId }
            if ($parent -and $parent.CommandLine -like "*uvicorn*") { $kill.Add([int]$parent.ProcessId) }
        }
    }
    for ($i = 0; $i -lt $kill.Count; $i++) {   # add descendants (the list grows while we walk it)
        foreach ($c in ($all | Where-Object { $_.ParentProcessId -eq $kill[$i] })) {
            if (-not $kill.Contains([int]$c.ProcessId)) { $kill.Add([int]$c.ProcessId) }
        }
    }
    foreach ($procId in $kill) {
        $p = $all | Where-Object { $_.ProcessId -eq $procId }
        $desc = if ($p) { $p.CommandLine } else { "(already exited)" }
        Write-Host "stopping server on port $Port - pid ${procId}: $desc"
        Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
    }
    for ($i = 0; $i -lt 40; $i++) {
        if (-not (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 250
    }
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) {
        Write-Host "port $Port is still in use - stop that process and run again" -ForegroundColor Red; exit 1
    }
    Write-Host "port $Port is free"
}

# 3. Fresh demo database every run (this is what makes a second run identical to the first)
foreach ($f in @($DemoDb, "$DemoDb-wal", "$DemoDb-shm")) { if (Test-Path $f) { Remove-Item $f -Force } }
Write-Host "demo.db reset"

# Native commands from here on: their stderr (warnings, uvicorn logs) must never abort the script;
# success is judged by exit codes.
$ErrorActionPreference = "Continue"

# 4. Seed: posture drift for innoway.az (earlier p=reject, now p=none -> change events, watched)
& $Py scripts\seed_drift.py innoway.az
if ($LASTEXITCODE -ne 0) { Write-Host "seed_drift.py failed" -ForegroundColor Red; exit 1 }

# 5. Seed: a lookalike check for innoway.az from the offline cache, stored like the app stores one
#    (the report shows the lookalike section only for a check from the last 7 days)
$lookalike = @'
import sys
from app import db
from app.dmarc import organizational_domain
from app.lookalike import scan
db.init_db()
org = organizational_domain("innoway.az")
r = scan("innoway.az")
if r.get("error"):
    print("lookalike check failed:", r["error"]); sys.exit(1)
db.save_lookalike_scan(org, r)
print("lookalike check stored for %s: %s names checked (cached data)" % (org, r.get("checked", "?")))
'@
$lookalike | & $Py -
if ($LASTEXITCODE -ne 0) { Write-Host "lookalike seed failed" -ForegroundColor Red; exit 1 }

# 6. URLs in demo order
Write-Host ""
Write-Host "Open in this order:" -ForegroundColor Cyan
Write-Host "  1. $Base/                              audit app: scan innoway.az, RUA, red team, roadmap + PDF, lookalikes"
Write-Host "  2. $Base/scan?domain=innoway.az        verdict, reason chain, spoofing simulator"
Write-Host "  3. $Base/senders                       upload fixtures\google.com!northwind.example!*.zip"
Write-Host "  4. $Base/dashboard                     posture changes strip, monitored domains, batch scan"
Write-Host "  5. $Base/lookalike?domain=innoway.az    lookalike domains"
Write-Host "  6. $Base/report?domain=innoway.az      executive report (print to 2 pages)"
Write-Host ""

# 7. Server in the foreground (Ctrl+C to stop)
Write-Host "starting uvicorn app.main:app --port $Port (offline demo mode)" -ForegroundColor Cyan
& $Py -m uvicorn app.main:app --port $Port
