[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$projectDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$secretDirectory = Join-Path $projectDirectory "secrets"

New-Item -ItemType Directory -Force -Path $secretDirectory | Out-Null

function Initialize-LocalSecret {
    param([Parameter(Mandatory)][string]$Name)

    $secretPath = Join-Path $secretDirectory "$Name.txt"
    if (-not (Test-Path -LiteralPath $secretPath)) {
        $bytes = New-Object byte[] 32
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
        $value = -join ($bytes | ForEach-Object { $_.ToString("x2") })
        $utf8WithoutBom = New-Object Text.UTF8Encoding($false)
        [IO.File]::WriteAllText($secretPath, $value, $utf8WithoutBom)
        Write-Host "Created local secret: $Name"
    }
}

function Initialize-LocalBinarySecret {
    param([Parameter(Mandatory)][string]$Name)

    $secretPath = Join-Path $secretDirectory "$Name.bin"
    if (-not (Test-Path -LiteralPath $secretPath)) {
        $bytes = New-Object byte[] 32
        $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
        [IO.File]::WriteAllBytes($secretPath, $bytes)
        Write-Host "Created local binary secret: $Name"
    }
}

Initialize-LocalSecret "postgres_password"
Initialize-LocalSecret "part3_ingest_api_key"
Initialize-LocalSecret "part3_analyst_api_key"
Initialize-LocalSecret "part2_admin_password"
Initialize-LocalSecret "redis_password"
Initialize-LocalSecret "keycloak_admin_password"
Initialize-LocalSecret "keycloak_db_password"
Initialize-LocalSecret "grafana_admin_password"
Initialize-LocalSecret "grafana_oauth_client_secret"
Initialize-LocalSecret "kibana_oauth_client_secret"
Initialize-LocalSecret "prometheus_oauth_client_secret"
Initialize-LocalBinarySecret "kibana_oauth_cookie_secret"
Initialize-LocalBinarySecret "prometheus_oauth_cookie_secret"

Push-Location $projectDirectory
try {
    docker compose config --quiet
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose configuration is invalid" }

    docker compose up -d --build
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose failed to start" }

    docker compose ps
}
finally {
    Pop-Location
}

Write-Host "Local stack requested. Wait until every service reports healthy."
Write-Host "Honeypot: http://127.0.0.1:8088/"
Write-Host "LAN Honeypot: http://<IP-LAN-CUA-MAY-CHAY>:8080/"
Write-Host "SSH honeypot: ssh -p 2222 admin@127.0.0.1"
Write-Host "Dashboard: http://127.0.0.1:8088/dashboard/"
Write-Host "API docs: http://127.0.0.1:8088/api-docs/docs"
Write-Host "Keycloak: http://127.0.0.1:8180/admin/"
