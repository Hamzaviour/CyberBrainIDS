# CyberBrain IDS Frontend Startup
Set-Location $PSScriptRoot

if (-not (Test-Path "node_modules")) {
    npm install
}

Write-Host "Starting SOC Dashboard on http://localhost:5173"
npm run dev
