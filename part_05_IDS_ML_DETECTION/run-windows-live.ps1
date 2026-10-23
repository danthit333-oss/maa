[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Interface,

    [string]$CaptureFilter = "tcp and (port 8080 or port 2222)",

    [ValidateRange(0.01, 1.0)]
    [double]$ConfidenceThreshold = 0.70,

    [switch]$SkipSuricata
)

$ErrorActionPreference = "Stop"
$part5Directory = $PSScriptRoot
$projectDirectory = Split-Path -Parent $part5Directory
$deploymentDirectory = Join-Path $projectDirectory "part_08_DOCKER_DEPLOYMENT"
$runtimeDirectory = Join-Path $part5Directory "runtime\suricata-windows"
$lockPath = Join-Path $runtimeDirectory "windows-live.pid"
$suricataPath = "C:\Program Files\Suricata\suricata.exe"
$suricataConfig = "C:\Program Files\Suricata\suricata.yaml"
$npcapDirectory = "C:\Windows\System32\Npcap"
$rulesPath = Join-Path $part5Directory "config\suricata\honeypot.rules"
$manifestPath = Join-Path $projectDirectory "part_01_AI_ML\artifacts\manifest.json"
$apiKeyPath = Join-Path $deploymentDirectory "secrets\part3_ingest_api_key.txt"
$uvCache = Join-Path $projectDirectory ".uv-cache"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdministrator) {
    throw "Mo PowerShell bang Run as administrator de Npcap bat traffic live."
}

foreach ($requiredPath in @($manifestPath, $apiKeyPath, $rulesPath)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
        throw "Khong tim thay file bat buoc: $requiredPath"
    }
}
if (-not $SkipSuricata) {
    foreach ($requiredPath in @($suricataPath, $suricataConfig, $npcapDirectory)) {
        if (-not (Test-Path -LiteralPath $requiredPath)) {
            throw "Khong tim thay thanh phan Suricata/Npcap: $requiredPath"
        }
    }
}

New-Item -ItemType Directory -Force -Path $runtimeDirectory | Out-Null
New-Item -ItemType Directory -Force -Path $uvCache | Out-Null
$existingPid = if (Test-Path -LiteralPath $lockPath) {
    (Get-Content -Raw $lockPath -ErrorAction SilentlyContinue).Trim()
} else { "" }
if ($existingPid -match "^\d+$" -and (Get-Process -Id ([int]$existingPid) -ErrorAction SilentlyContinue)) {
    throw "Windows live sensor da dang chay voi PID=$existingPid."
}
Set-Content -LiteralPath $lockPath -Value $PID -Encoding ascii
$env:UV_CACHE_DIR = $uvCache
$env:Path = "$npcapDirectory;$env:Path"

$suricataProcess = $null
$eveForwarderProcess = $null
Push-Location $part5Directory
try {
    if (-not $SkipSuricata) {
        $suricataArguments = @(
            "-c", "`"$suricataConfig`"",
            "-i", "`"$Interface`"",
            "-S", "`"$rulesPath`"",
            "-l", "`"$runtimeDirectory`""
        )
        if ($CaptureFilter) {
            $suricataArguments += $CaptureFilter
        }
        $suricataProcess = Start-Process `
            -FilePath $suricataPath `
            -ArgumentList $suricataArguments `
            -WorkingDirectory (Split-Path -Parent $suricataPath) `
            -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $runtimeDirectory "suricata.stdout.log") `
            -RedirectStandardError (Join-Path $runtimeDirectory "suricata.stderr.log") `
            -PassThru
        Start-Sleep -Seconds 3
        if ($suricataProcess.HasExited) {
            $errorLog = Get-Content -Raw (Join-Path $runtimeDirectory "suricata.stderr.log") -ErrorAction SilentlyContinue
            throw "Suricata dung som voi exit code $($suricataProcess.ExitCode). $errorLog"
        }
        Write-Host "Suricata Windows dang chay. PID=$($suricataProcess.Id)"
        Write-Host "EVE log: $(Join-Path $runtimeDirectory 'eve.json')"

        $uvPath = (Get-Command uv -ErrorAction Stop).Source
        $evePath = Join-Path $runtimeDirectory "eve.json"
        $forwarderArguments = @(
            "run", "--no-sync", "python", "-m", "ids_bridge.collector",
            "`"$evePath`"",
            "--type", "suricata",
            "--api-url", "http://127.0.0.1:8090",
            "--api-key-file", "`"$apiKeyPath`"",
            "--sensor-id", "suricata-windows-01",
            "--follow",
            "--alerts-only"
        )
        $eveForwarderProcess = Start-Process `
            -FilePath $uvPath `
            -ArgumentList $forwarderArguments `
            -WorkingDirectory $part5Directory `
            -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $runtimeDirectory "eve-forwarder.stdout.log") `
            -RedirectStandardError (Join-Path $runtimeDirectory "eve-forwarder.stderr.log") `
            -PassThru
        Start-Sleep -Seconds 2
        if ($eveForwarderProcess.HasExited) {
            $errorLog = Get-Content -Raw (Join-Path $runtimeDirectory "eve-forwarder.stderr.log") -ErrorAction SilentlyContinue
            throw "EVE forwarder dung som voi exit code $($eveForwarderProcess.ExitCode). $errorLog"
        }
        Write-Host "Suricata EVE forwarder dang chay. PID=$($eveForwarderProcess.Id)"
    }

    $arguments = @(
        "run", "--no-sync", "python", "-m", "ids_bridge.live_sensor",
        "--interface", $Interface,
        "--api-url", "http://127.0.0.1:8090",
        "--api-key-file", $apiKeyPath,
        "--sensor-id", "ids-ml-windows-01",
        "--manifest", $manifestPath,
        "--confidence-threshold", $ConfidenceThreshold.ToString([Globalization.CultureInfo]::InvariantCulture),
        "--idle-timeout", "5",
        "--active-timeout", "30",
        "--max-packets", "256"
    )
    if ($CaptureFilter) {
        $arguments += @("--capture-filter", $CaptureFilter)
    }

    Write-Host "XGBoost live sensor dang chay tren interface: $Interface"
    Write-Host "Nhan Ctrl+C de dung ca AI sensor va Suricata do script khoi dong."
    & uv @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "AI sensor dung voi exit code $LASTEXITCODE"
    }
}
finally {
    if ($eveForwarderProcess -and -not $eveForwarderProcess.HasExited) {
        Stop-Process -Id $eveForwarderProcess.Id -ErrorAction SilentlyContinue
        $eveForwarderProcess.WaitForExit(5000) | Out-Null
        Write-Host "Da dung EVE forwarder PID=$($eveForwarderProcess.Id)."
    }
    if ($suricataProcess -and -not $suricataProcess.HasExited) {
        Stop-Process -Id $suricataProcess.Id -ErrorAction SilentlyContinue
        $suricataProcess.WaitForExit(5000) | Out-Null
        Write-Host "Da dung Suricata PID=$($suricataProcess.Id)."
    }
    if (Test-Path -LiteralPath $lockPath) {
        $lockOwner = (Get-Content -Raw $lockPath -ErrorAction SilentlyContinue).Trim()
        if ($lockOwner -eq [string]$PID) {
            Remove-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
        }
    }
    Pop-Location
}
