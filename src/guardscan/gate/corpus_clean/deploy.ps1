param(
    [Parameter(Mandatory)] [string] $Environment,
    [string] $Version = "latest"
)
$ErrorActionPreference = "Stop"

$artifact = Join-Path $env:TEMP "app-$Version.zip"
Invoke-WebRequest -Uri "https://artifacts.example.com/app/$Version.zip" -OutFile $artifact
$hash = (Get-FileHash $artifact -Algorithm SHA256).Hash
$expected = (Invoke-RestMethod "https://artifacts.example.com/app/$Version.sha256").Trim()
if ($hash -ne $expected) { throw "Checksum mismatch for $artifact" }

Expand-Archive -Path $artifact -DestinationPath "C:\Services\App\$Environment" -Force
Restart-Service -Name "App-$Environment"
Write-Host "Deployed $Version to $Environment"
