$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
$env:CARGO_TARGET_DIR = 'C:\Users\user\AppData\Local\Temp\opencode\dnshive_target'

Write-Host '--- cargo test ---'
& cargo test --release 2>&1 | Select-String -Pattern 'running|test result|error|FAILED' | Select-Object -Last 8

Write-Host ''
Write-Host '--- cargo build ---'
& cargo build --release 2>&1 | Select-Object -Last 20
Write-Host ("exit: " + $LASTEXITCODE)

if (Test-Path "$env:CARGO_TARGET_DIR\release\dnshive.exe") {
  Copy-Item "$env:CARGO_TARGET_DIR\release\dnshive.exe" '.\dnshive.exe' -Force
  Get-Item '.\dnshive.exe' | Select-Object Name, Length
}
