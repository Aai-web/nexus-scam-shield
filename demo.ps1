$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "=== Nexus Scam Shield — 2-Phase Main + Clone Demo Mode ===" -ForegroundColor Cyan

# Start Phase 2 Isolated Clone Sandbox Backend (port 8001)
Push-Location "$root\backend_clone"
$cloneProc = Start-Process -FilePath "$root\backend\.venv\Scripts\uvicorn.exe" -ArgumentList "app.main:app --host 127.0.0.1 --port 8001" -PassThru
Pop-Location

# Start Phase 1 Main Protected Backend (port 8000)
Push-Location "$root\backend"
& ".\.venv\Scripts\alembic.exe" upgrade head
& ".\.venv\Scripts\python.exe" -m app.seed
$backendProc = Start-Process -FilePath ".\.venv\Scripts\uvicorn.exe" -ArgumentList "app.main:app --host 127.0.0.1 --port 8000" -PassThru
Pop-Location

Push-Location "$root\frontend"
Write-Host "Phase 1 Main API  : http://127.0.0.1:8000/docs" -ForegroundColor Green
Write-Host "Phase 2 Clone API : http://127.0.0.1:8001/clone/health" -ForegroundColor Yellow
Write-Host "Frontend UI       : http://localhost:5173" -ForegroundColor Green
try {
    npm run dev
} finally {
    if ($backendProc -and !$backendProc.HasExited) { Stop-Process -Id $backendProc.Id -Force }
    if ($cloneProc -and !$cloneProc.HasExited) { Stop-Process -Id $cloneProc.Id -Force }
    Pop-Location
}
