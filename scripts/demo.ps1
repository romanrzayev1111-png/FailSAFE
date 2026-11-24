# One-command stage demo: offline data, separate demo database, seeded state, server on 8765.
#
#   powershell -ExecutionPolicy Bypass -File scripts\demo.ps1
#
# Safe to run repeatedly: domain/audit tables in demo.db are reset on every run while operator
# credentials and active sessions are preserved (pass -ResetAuth to rotate credentials).
# The real failsafe.db is never modified. Ctrl+C stops the server.

param(
    [int]$Port = 8765,
    [string]$DbName = "",
    [switch]$ResetAuth
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
$Base = "http://127.0.0.1:$Port"
$ResolvedDb = if ($DbName) { $DbName } elseif ($Port -eq 8765) { "demo.db" } else { "demo-$Port.db" }
$DemoDb = Join-Path $Root $ResolvedDb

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

# Native commands from here on: their stderr (warnings, uvicorn logs) must never abort the script;
# success is judged by exit codes.
$ErrorActionPreference = "Continue"

# 3. Reset demo domain/audit tables while preserving operator credentials & active sessions
#    (pass -ResetAuth to wipe users/sessions and generate a new password).
if ($ResetAuth) {
    foreach ($f in @($DemoDb, "$DemoDb-wal", "$DemoDb-shm")) { if (Test-Path $f) { Remove-Item $f -Force } }
    Write-Host "$ResolvedDb + auth reset (-ResetAuth)"
} else {
    & $Py -c "import sys; from app import db; sys.exit(0 if db.reset_demo_data() else 1)"
    if ($LASTEXITCODE -ne 0) {
        foreach ($f in @($DemoDb, "$DemoDb-wal", "$DemoDb-shm")) { if (Test-Path $f) { Remove-Item $f -Force } }
        & $Py -c "import sys; from app import db; sys.exit(0 if db.init_db() else 1)"
        if ($LASTEXITCODE -ne 0) { Write-Host "could not initialise $DemoDb" -ForegroundColor Red; exit 1 }
        Write-Host "$ResolvedDb recreated"
    } else {
        Write-Host "$ResolvedDb data reset (operator credentials & sessions preserved)"
    }
}

# 4. Seed: posture drift for innoway.az (12h earlier p=reject, now p=none -> change events inside 24h view, watched)
& $Py scripts\seed_drift.py innoway.az --hours-ago 12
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

# 6. Prefill the portfolio: every other domain in the offline cache, through the same batch scan
#    and storage path the Portfolio page uses (app.main.batch_scan -> collect -> evaluate -> db.save_scan).
#    innoway.az is skipped: its latest scan must stay the one the seeded drift events point at.
$prefill = @'
import asyncio, sys
from app import db
from app.collector import offline_info
from app.main import batch_scan
db.init_db()
info = offline_info() or {}
if info.get("error") or not info.get("domains"):
    print("offline cache unavailable:", info.get("error")); sys.exit(1)
have = {r["domain"] for r in db.portfolio()}
todo = [d for d in info["domains"] if d not in have]
res = asyncio.run(batch_scan(todo))
rows = res.get("rows") or res.get("results") or []
bad = [r for r in rows if r.get("error")]
for r in bad:
    print("  scan error:", r.get("domain"), r.get("error"))
print("portfolio prefilled: %d scanned now, %d already present, %d domains in the portfolio"
      % (len(todo), len(have), len({r["domain"] for r in db.portfolio()})))
sys.exit(1 if bad else 0)
'@
$prefill | & $Py -
if ($LASTEXITCODE -ne 0) { Write-Host "portfolio prefill failed" -ForegroundColor Red; exit 1 }

# 6b. Seed demo RUA sender inventory (3 fictional northwind.example fixtures, offline)
$seedRua = @'
import sys
from pathlib import Path
from app import db
from app.collector import get_ptr
from app.rua import analyze_files

db.init_db()
fdir = Path("fixtures")
paths = sorted(fdir.glob("*northwind.example*"))
if not paths:
    print("no northwind.example RUA fixtures found"); sys.exit(1)
files = [(p.name, p.read_bytes()) for p in paths]
res = analyze_files(files, rdns=get_ptr)
if res.get("error"):
    print("RUA seed failed:", res["error"]); sys.exit(1)
db.save_inventory("demo-rua", res)
print("RUA sender inventory seeded: %d messages across %d senders (%s)"
      % (res["total_volume"], len(res["senders"]), ", ".join(res["policy_domains"])))
'@
$seedRua | & $Py -
if ($LASTEXITCODE -ne 0) { Write-Host "RUA seed failed" -ForegroundColor Red; exit 1 }

# 6c. Ensure persistent demo login user (preserves saved password across restarts; never hardcoded)
$env:FAILSAFE_RESET_AUTH = if ($ResetAuth) { "1" } else { "0" }
$seedUser = @'
import glob, os
from pathlib import Path
from app.auth import ensure_demo_user

root = Path.cwd()
candidates = [str(root / "failsafe.db"), str(root / "demo.db")]
candidates.extend(sorted(glob.glob(str(root / "demo-*.db"))))
user, pw, preserved = ensure_demo_user(
    "admin",
    os.environ.get("FAILSAFE_DEMO_PASSWORD") or None,
    reset=(os.environ.get("FAILSAFE_RESET_AUTH") == "1"),
    fallback_dbs=tuple(candidates),
)
state = "preserved" if preserved else "set"
print(f"{user}\t{state}\t{pw or ''}")
'@
$credLine = ($seedUser | & $Py - | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0 -or -not $credLine) { Write-Host "demo user seed failed" -ForegroundColor Red; exit 1 }
$credParts = $credLine.Split("`t", 3)
$DemoUser = $credParts[0]
$DemoState = $credParts[1]
$DemoPass = $credParts[2]

# 7. Pre-stage checklist and URLs
Write-Host ""
if ($DemoState -eq "preserved") {
    Write-Host "Demo credentials (persisted across restarts):" -ForegroundColor Green
    Write-Host "  Login URL : $Base/login"
    Write-Host "  Username  : $DemoUser"
    Write-Host "  Password  : (unchanged - saved in $ResolvedDb; pass -ResetAuth to generate a new password)"
} else {
    Write-Host "Demo credentials (saved persistently in $ResolvedDb):" -ForegroundColor Green
    Write-Host "  Login URL : $Base/login"
    Write-Host "  Username  : $DemoUser"
    Write-Host "  Password  : $DemoPass"
}
Write-Host ""
Write-Host "Before you go on stage:" -ForegroundColor Cyan
Write-Host "  [ ] in a second window: powershell -ExecutionPolicy Bypass -File scripts\render_report.ps1"
Write-Host "      then open demo-out\FailSafe-innoway.az.pdf in a browser tab"
Write-Host "  [ ] browser zoom 90-100%"
Write-Host "  [ ] open these tabs in this order:"
Write-Host "        1. $Base/                          (Overview)"
Write-Host "        2. $Base/domains                   (Domains queue)"
Write-Host "        3. $Base/domains/innoway.az        (Domain detail · Posture, Spoof proof, Roadmap, Lookalikes)"
Write-Host "        4. $Base/senders                   (DMARC RUA Senders)"
Write-Host "        5. $Base/monitoring                (Scheduled watches & drift events)"
Write-Host "        6. $Base/reports?domain=innoway.az (Executive report & PDF)"
Write-Host "  [ ] do not upload the RUA samples until the senders step"
Write-Host "      (fixtures\google.com!northwind.example!*.zip)"
Write-Host ""

# 8. Server in the foreground on loopback only (Ctrl+C to stop)
Write-Host "starting uvicorn app.main:app --host 127.0.0.1 --port $Port (offline demo mode)" -ForegroundColor Cyan
& $Py -m uvicorn app.main:app --host 127.0.0.1 --port $Port
