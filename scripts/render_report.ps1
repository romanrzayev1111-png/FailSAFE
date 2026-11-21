# Render the innoway.az executive report to a clean PDF while the demo server (scripts\demo.ps1) is up.
#
#   powershell -ExecutionPolicy Bypass -File scripts\render_report.ps1
#
# Output: demo-out\FailSafe-innoway.az.pdf, printed by headless Chrome with --no-pdf-header-footer
# (no localhost URL, no date line). Refuses to render once a RUA inventory is stored in demo.db,
# because the report would then carry the "uploaded inventory is for northwind.example" note.

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
$DemoDb = Join-Path $Root "demo.db"
$Url = "http://127.0.0.1:8765/report?domain=innoway.az"
$OutDir = Join-Path $Root "demo-out"
$Out = Join-Path $OutDir "FailSafe-innoway.az.pdf"
$Chrome = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
            "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
            "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1

function Stop-Render($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

Set-Location $Root
if (-not $Chrome) { Stop-Render "Google Chrome not found" }
if (-not (Test-Path $Py)) { Stop-Render "missing $Py" }
if (-not (Test-Path $DemoDb)) { Stop-Render "demo.db not found - run scripts\demo.ps1 first" }

# 1. Guard: no RUA inventory may be stored yet (senders page -> inventories, NiceGUI RUA tab -> audit_history)
$guard = @'
import sqlite3, sys
c = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
def count(sql):
    try:
        return c.execute(sql).fetchone()[0]
    except sqlite3.OperationalError:   # table not created yet = nothing stored
        return 0
print(count("SELECT COUNT(*) FROM inventories") + count("SELECT COUNT(*) FROM audit_history WHERE kind = 'rua'"))
'@
$stored = ($guard | & $Py - $DemoDb | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0) { Stop-Render "could not read demo.db" }
if ([int]$stored -gt 0) {
    Stop-Render ("A RUA inventory is already stored in demo.db ($stored), so the report would show the " +
                 "northwind.example inventory note. Rerun scripts\demo.ps1 first, then run this script " +
                 "before uploading any RUA file.")
}

# 2. The demo server must be up, in offline demo mode, with the lookalike section in the report
try { $page = Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 $Url } catch { $page = $null }
if (-not $page -or $page.StatusCode -ne 200) { Stop-Render "the demo server is not answering at $Url - start scripts\demo.ps1 first" }
if ($page.Content -notmatch "CACHED DATA") { Stop-Render "the server on 8765 is not in offline demo mode - start it with scripts\demo.ps1" }
if ($page.Content -notmatch "Lookalike exposure") { Stop-Render "the report has no lookalike section - rerun scripts\demo.ps1" }

# 3. Render with headless Chrome (own throwaway profile, no header/footer)
New-Item -ItemType Directory -Force $OutDir | Out-Null
if (Test-Path $Out) { Remove-Item $Out -Force }
$profileDir = Join-Path $env:TEMP ("failsafe-render-" + [guid]::NewGuid())
$chromeArgs = @("--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
          "--user-data-dir=`"$profileDir`"", "--no-pdf-header-footer", "--virtual-time-budget=5000",
          "--print-to-pdf=`"$Out`"", "`"$Url`"")
$p = Start-Process -FilePath $Chrome -ArgumentList $chromeArgs -Wait -PassThru -WindowStyle Hidden
Remove-Item $profileDir -Recurse -Force -ErrorAction SilentlyContinue
if (-not (Test-Path $Out)) { Stop-Render "Chrome did not write $Out (exit $($p.ExitCode))" }

# 4. Check: exactly 2 pages
$bytes = [System.IO.File]::ReadAllBytes($Out)
$text = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
$pages = ([regex]::Matches($text, "/Type\s*/Page[^s]")).Count
if ($pages -ne 2) { Stop-Render "rendered $pages pages, expected 2: $Out" }

Write-Host "rendered $Out (2 pages, lookalike section included, no header/footer)" -ForegroundColor Green
Write-Host "open it in a browser tab: file:///$($Out -replace '\\','/')"
