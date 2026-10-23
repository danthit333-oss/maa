[CmdletBinding()]
param([switch]$CoreOnly)

$ErrorActionPreference = "Stop"
$projectDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path

Push-Location $projectDirectory
try {
    & (Join-Path $projectDirectory "local-up.ps1")
    if (-not $CoreOnly) {
        docker compose --profile monitoring --profile siem up -d --build
        if ($LASTEXITCODE -ne 0) { throw "Could not start monitoring and SIEM profiles" }
    }
    docker compose --profile monitoring --profile siem ps
}
finally {
    Pop-Location
}

Write-Host ""
Write-Host "System is ready:"
Write-Host "  Honeypot: http://127.0.0.1:8088/"
Write-Host "  LAN Honeypot: http://<IP-LAN-CUA-MAY-CHAY>:8080/ (run.bat configures Windows Firewall)"
Write-Host "  SSH honeypot: ssh -p 2222 admin@127.0.0.1"
Write-Host "  Dashboard: http://127.0.0.1:8088/dashboard/"
Write-Host "  API docs: http://127.0.0.1:8088/api-docs/docs"
Write-Host "  Keycloak: http://127.0.0.1:8180/admin/"
if (-not $CoreOnly) {
    Write-Host "  Grafana: http://127.0.0.1:3000/"
    Write-Host "  Kibana: http://127.0.0.1:5601/"
}
