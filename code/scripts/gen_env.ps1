# Creates .env from .env.example with random secrets (Windows PowerShell / PowerShell 7).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (Test-Path .env) { Write-Host ".env already exists, not overwriting."; exit 1 }

function New-Secret([int]$bytes) {
    $b = New-Object byte[] $bytes
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    return (($b | ForEach-Object { $_.ToString("x2") }) -join "")
}

$text = Get-Content .env.example -Raw
$text = $text -replace '(?m)^POSTGRES_PASSWORD=.*', "POSTGRES_PASSWORD=$(New-Secret 24)"
$text = $text -replace '(?m)^REDIS_PASSWORD=.*',    "REDIS_PASSWORD=$(New-Secret 24)"
$text = $text -replace '(?m)^SECRET_KEY=.*',        "SECRET_KEY=$(New-Secret 32)"
$text = $text -replace '(?m)^SETUP_TOKEN=.*',      "SETUP_TOKEN=$(New-Secret 16)"
# ASCII, no BOM: a BOM would corrupt the first variable name for Docker
[IO.File]::WriteAllText((Join-Path (Get-Location) ".env"), $text, (New-Object Text.ASCIIEncoding))
Write-Host ".env created with random secrets. Add your AI keys if needed."
