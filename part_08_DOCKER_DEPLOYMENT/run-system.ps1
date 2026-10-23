[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Interface = "",

    [switch]$NoSensor,
    [switch]$NoBrowser,
    [switch]$NoSiem,
    [switch]$CoreOnly
)

$ErrorActionPreference = "Stop"
$deploymentDirectory = $PSScriptRoot
$projectDirectory = Split-Path -Parent $deploymentDirectory
$sensorScript = Join-Path $projectDirectory "part_05_IDS_ML_DETECTION\run-windows-live.ps1"
$sensorLock = Join-Path $projectDirectory "part_05_IDS_ML_DETECTION\runtime\suricata-windows\windows-live.pid"
$dockerDesktop = "C:\Program Files\Docker\Docker\Docker Desktop.exe"

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Start-ElevatedCopy {
    $arguments = @(
        "-NoLogo",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`""
    )
    if ($Interface) { $arguments += @("-Interface", "`"$Interface`"") }
    if ($NoSensor) { $arguments += "-NoSensor" }
    if ($NoBrowser) { $arguments += "-NoBrowser" }
    if ($NoSiem) { $arguments += "-NoSiem" }
    if ($CoreOnly) { $arguments += "-CoreOnly" }
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $arguments
}

function Wait-DockerEngine {
    param([int]$TimeoutSeconds = 150)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        docker info *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Write-Host "Dang cho Docker Engine san sang..."
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    throw "Docker Engine khong san sang sau $TimeoutSeconds giay. Kiem tra Docker Desktop."
}

function Test-SensorRunning {
    if (-not (Test-Path -LiteralPath $sensorLock)) { return $false }
    $sensorPid = (Get-Content -Raw $sensorLock -ErrorAction SilentlyContinue).Trim()
    if ($sensorPid -notmatch "^\d+$") {
        Remove-Item -LiteralPath $sensorLock -Force -ErrorAction SilentlyContinue
        return $false
    }
    if (Get-Process -Id ([int]$sensorPid) -ErrorAction SilentlyContinue) { return $true }
    Remove-Item -LiteralPath $sensorLock -Force -ErrorAction SilentlyContinue
    return $false
}

function Get-ActiveLanConfiguration {
    $configuration = Get-NetIPConfiguration |
        Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.IPv4Address.IPAddress } |
        Select-Object -First 1
    if (-not $configuration) {
        throw "Khong tim thay card mang LAN co IPv4 va default gateway."
    }
    return [pscustomobject]@{
        InterfaceAlias = $configuration.InterfaceAlias
        IPv4Address = $configuration.IPv4Address.IPAddress
    }
}

function Enable-LanHoneypotFirewall {
    param([int]$Port = 8080)

    $ruleName = "Honeypot-LAN-Web-$Port"
    $existing = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-NetFirewallRule `
            -Name $ruleName `
            -DisplayName "Honeypot LAN Web TCP $Port" `
            -Description "Allow only devices on the local subnet to reach the Web Honeypot." `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $Port `
            -Profile Any `
            -RemoteAddress LocalSubnet | Out-Null
    }
    else {
        Set-NetFirewallRule `
            -Name $ruleName `
            -Enabled True `
            -Direction Inbound `
            -Action Allow `
            -Profile Any `
            -RemoteAddress LocalSubnet | Out-Null
    }
}

if (-not (Test-Administrator)) {
    Write-Host "Dang yeu cau quyen Administrator cho Docker, Npcap va Suricata..."
    Start-ElevatedCopy
    exit 0
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Khong tim thay lenh docker. Hay cai Docker Desktop va mo lai run.bat."
}

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    if (-not (Test-Path -LiteralPath $dockerDesktop)) {
        throw "Khong tim thay Docker Desktop tai $dockerDesktop"
    }
    Write-Host "Dang khoi dong Docker Desktop..."
    Start-Process -FilePath $dockerDesktop
}
Wait-DockerEngine
Write-Host "Docker Engine da san sang."

$lanConfiguration = Get-ActiveLanConfiguration
if (-not $Interface) {
    $Interface = $lanConfiguration.InterfaceAlias
}
Enable-LanHoneypotFirewall -Port 8080
Write-Host "Web Honeypot LAN: http://$($lanConfiguration.IPv4Address):8080/"
Write-Host "Firewall chi cho phep nguon trong LocalSubnet truy cap TCP 8080."

Push-Location $deploymentDirectory
try {
    Write-Host "Khoi dong he thong Honeypot loi..."
    & .\local-up.ps1
    if ($LASTEXITCODE -ne 0) { throw "Khong khoi dong duoc core stack." }

    Write-Host "Khoi dong Prometheus va Grafana..."
    docker compose --profile monitoring up -d prometheus prometheus-oauth2-proxy grafana
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Khong khoi dong duoc monitoring stack (Prometheus/Grafana). Tiep tuc voi core stack."
    }

    if (-not $NoSiem -and -not $CoreOnly) {
        Write-Host "Khoi dong Elasticsearch, Kibana va Filebeat (SIEM)..."
        docker compose --profile siem up -d elasticsearch kibana kibana-setup kibana-oauth2-proxy filebeat
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Khong khoi dong duoc SIEM stack (co the do khong du bo nho RAM). He thong van hoat dong binh thuong voi Core va Dashboard."
        }
    } else {
        Write-Host "Bo qua SIEM stack (Elasticsearch/Kibana) de toi uu bo nho RAM."
    }

    Write-Host "Trang thai container:"
    docker compose ps
}
finally {
    Pop-Location
}

if (-not $NoSensor) {
    if (-not (Test-Path -LiteralPath $sensorScript)) {
        throw "Khong tim thay Windows live sensor: $sensorScript"
    }
    if (Test-SensorRunning) {
        Write-Host "Suricata + XGBoost live sensor da dang chay; khong mo them ban trung lap."
    }
    else {
        $sensorArguments = @(
            "-NoLogo",
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-NoExit",
            "-File", "`"$sensorScript`"",
            "-Interface", "`"$Interface`""
        )
        Write-Host "Mo Suricata + XGBoost live tren interface: $Interface"
        Start-Process -FilePath "powershell.exe" -ArgumentList $sensorArguments
    }
}

if (-not $NoBrowser) {
    Start-Process -FilePath "explorer.exe" -ArgumentList "http://127.0.0.1:8088/dashboard/"
    Start-Process -FilePath "explorer.exe" -ArgumentList "http://127.0.0.1:3000/d/honeypot-operations/honeypot-operations"
    if (-not $NoSiem -and -not $CoreOnly) {
        Start-Process -FilePath "explorer.exe" -ArgumentList "http://127.0.0.1:5601/app/dashboards#/view/honeypot-overview"
    }
}

Write-Host ""
Write-Host "HE THONG DA DUOC KHOI DONG"
Write-Host "Honeypot local: http://127.0.0.1:8088/"
Write-Host "Honeypot LAN:   http://$($lanConfiguration.IPv4Address):8080/"
Write-Host "Dashboard: http://127.0.0.1:8088/dashboard/"
Write-Host "Grafana:   http://127.0.0.1:3000/"
Write-Host "Kibana:    http://127.0.0.1:5601/"
Write-Host "Prometheus:http://127.0.0.1:9090/"
Write-Host "Dang nhap Dashboard, Grafana, Kibana va Prometheus bang cung tai khoan Keycloak."
Write-Host "SSH moi:   ssh -p 2222 admin@127.0.0.1"
if (-not $NoSensor) {
    Write-Host "Part 5:    interface $Interface; dong cua so sensor hoac nhan Ctrl+C de dung."
}
