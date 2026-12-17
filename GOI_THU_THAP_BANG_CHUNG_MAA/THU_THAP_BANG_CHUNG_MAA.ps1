[CmdletBinding()]
param(
    [string]$ComposeFile = ""
)
$ErrorActionPreference = "Continue"
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
if (-not $ComposeFile) {
    $ComposeFile = Join-Path $scriptDir "part_08_DOCKER_DEPLOYMENT\compose.yaml"
}
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outDir = Join-Path $scriptDir "maa_architecture_evidence_$timestamp"
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

function Save-Text {
    param([string]$Name, [scriptblock]$Action)
    $path = Join-Path $outDir $Name
    try { (& $Action 2>&1 | Out-String -Width 300) | Set-Content -Path $path -Encoding UTF8 }
    catch { $_ | Out-String | Set-Content -Path $path -Encoding UTF8 }
}
if (-not (Test-Path -LiteralPath $ComposeFile)) {
    "Không tìm thấy compose.yaml: $ComposeFile. Hãy đặt script tại thư mục gốc repository MAA." |
        Set-Content (Join-Path $outDir "00_ERROR.txt") -Encoding UTF8
    throw "Không tìm thấy compose.yaml."
}
$composeArgs = @("compose", "-f", $ComposeFile, "--profile", "siem", "--profile", "network", "--profile", "monitoring")

Save-Text "00_METADATA.txt" {
    "CollectedAt=$(Get-Date -Format o)"
    "Computer=$env:COMPUTERNAME"
    "OS=$((Get-CimInstance Win32_OperatingSystem).Caption)"
    "ComposeFile=$ComposeFile"
    "ComposeSHA256=$((Get-FileHash -Algorithm SHA256 -LiteralPath $ComposeFile).Hash)"
    docker version
    docker compose version
}
Save-Text "01_COMPOSE_SERVICES.txt" { & docker @composeArgs config --services }
Save-Text "01B_COMPOSE_NETWORKS.txt" { & docker @composeArgs config --networks }
Save-Text "02_COMPOSE_PS_ALL_PROFILES.txt" { & docker @composeArgs ps -a }
Save-Text "03_DOCKER_NETWORK_LIST.txt" { docker network ls }

$allNetworkNames = @(docker network ls --format "{{.Name}}")
$targetNetworkNames = @($allNetworkNames | Where-Object {
    $_ -match '(^|[_-])(public|lan_ingress|lure|control|data|siem|auth)$'
})
Save-Text "04_DOCKER_NETWORK_INSPECT.txt" {
    foreach ($networkName in $targetNetworkNames) {
        "===== NETWORK: $networkName ====="
        docker network inspect $networkName
    }
}

$containerIds = @(& docker @composeArgs ps -a -q | Where-Object { $_ -match '^[0-9a-f]{12,64}$' } | Select-Object -Unique)
$runtimeSummary = @()
if ($containerIds.Count -gt 0) {
    foreach ($cid in $containerIds) {
        $c = @(docker inspect $cid | ConvertFrom-Json)[0]
        $health = "not-defined"
        if ($c.State -and $c.State.PSObject.Properties.Name -contains "Health") { $health = $c.State.Health.Status }
        $networks = @()
        if ($c.NetworkSettings -and $c.NetworkSettings.Networks) { $networks = @($c.NetworkSettings.Networks.PSObject.Properties.Name) }
        $portList = @()
        if ($c.NetworkSettings -and $c.NetworkSettings.Ports) {
            foreach ($prop in $c.NetworkSettings.Ports.PSObject.Properties) {
                if ($null -eq $prop.Value) { $portList += "$($prop.Name)=NOT_PUBLISHED" }
                else { foreach ($binding in $prop.Value) { $portList += "$($binding.HostIp):$($binding.HostPort)->$($prop.Name)" } }
            }
        }
        $mountList = @()
        if ($c.Mounts) {
            foreach ($mount in $c.Mounts) { $mountList += "$($mount.Destination) [RW=$($mount.RW)]" }
        }
        $runtimeSummary += [pscustomobject]@{
            Id = if ($cid.Length -ge 12) { $cid.Substring(0, 12) } else { $cid }
            Name = $c.Name.TrimStart("/")
            Image = $c.Config.Image
            State = $c.State.Status
            Health = $health
            Networks = $networks
            PortBindings = $portList
            ReadonlyRootfs = $c.HostConfig.ReadonlyRootfs
            CapDrop = $c.HostConfig.CapDrop
            SecurityOpt = $c.HostConfig.SecurityOpt
            MountDestinations = $mountList
        }
    }
}
$runtimeSummary | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $outDir "05_CONTAINER_RUNTIME_SUMMARY.json") -Encoding UTF8

Save-Text "06_HOST_PORT_TESTS.txt" {
    foreach ($port in @(8080,2222,8088,8090,8180,3000,5601,9090,5432,6379,9200)) {
        $r = Test-NetConnection -ComputerName 127.0.0.1 -Port $port -WarningAction SilentlyContinue
        "{0}: TcpTestSucceeded={1}" -f $port, $r.TcpTestSucceeded
    }
}
Save-Text "07_WINDOWS_FIREWALL_PROFILES.txt" {
    if (Get-Command Get-NetFirewallProfile -ErrorAction SilentlyContinue) {
        Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
    } else { "NetSecurity module/Get-NetFirewallProfile unavailable." }
}
Save-Text "08_WINDOWS_FIREWALL_RULES_PORT_8080.txt" {
    "===== INBOUND RULES MATCHING PORT 8080 OR 8180 ====="
    if (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue) {
        $rules = Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction SilentlyContinue
        $(foreach ($rule in $rules) {
            $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
            if ($pf -and (($pf.LocalPort -contains "8080") -or ($pf.LocalPort -contains "8180") -or ([string]$pf.LocalPort -match '(^|,|\s)(8080|8180)($|,|\s)'))) {
                $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue
                [pscustomobject]@{
                    Name = $rule.Name; DisplayName = $rule.DisplayName; Enabled = $rule.Enabled
                    Action = $rule.Action; Profile = $rule.Profile; Protocol = $pf.Protocol
                    LocalPort = ($pf.LocalPort -join ","); RemoteAddress = ($af.RemoteAddress -join ",")
                }
            }
        }) | Format-Table -AutoSize
    } else { "NetSecurity module/Get-NetFirewallRule unavailable." }
    
    "===== PROCESS LISTENING ON PORT 5432 (HOST) ====="
    Get-NetTCPConnection -LocalPort 5432 -ErrorAction SilentlyContinue | ForEach-Object {
        $svc = Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -eq $rule.OwningProcess -or $_.Name -like "*postgres*" } | Select-Object -First 1
        [pscustomobject]@{
            LocalAddress = $_.LocalAddress
            LocalPort = $_.LocalPort
            PID = $_.OwningProcess
            State = $_.State
            ServiceName = if ($svc) { $svc.Name } else { "N/A" }
            ServicePath = if ($svc) { $svc.PathName } else { "N/A" }
        }
    } | Format-Table -AutoSize
}
function Get-ServiceContainerId([string]$service) {
    $id = & docker @composeArgs ps -q $service 2>$null | Select-Object -First 1
    if ($id -and $id -match '^[0-9a-f]{12,64}$') { return $id }
    return $null
}
Save-Text "09_NGINX_MODSECURITY_CONFIG.txt" {
    foreach ($service in @("lan-web-edge", "edge")) {
        $id = Get-ServiceContainerId $service
        "===== SERVICE: $service | CONTAINER: $id ====="
        if ($id) {
            docker exec $id nginx -T 2>&1 | Select-String -Pattern 'listen |modsecurity|SecRuleEngine|SecAuditEngine|SecAuditLog|access_log|error_log|proxy_pass'
            docker exec $id sh -lc 'if [ -e /var/log/modsecurity/audit.json ]; then ls -l /var/log/modsecurity/audit.json; else echo "AUDIT_FILE_NOT_FOUND_IN_CONTAINER"; fi' 2>&1
        } else { "SERVICE_NOT_RUNNING_OR_NOT_CREATED" }
    }
}
Save-Text "10_FILEBEAT_INPUTS_AND_MOUNTS.txt" {
    $id = Get-ServiceContainerId "filebeat"
    if ($id) {
        docker exec $id sh -lc 'grep -nE "filebeat.inputs:|id: |paths:|/var/log/modsecurity|/var/log/suricata|/var/lib/cowrie|autodiscover" /usr/share/filebeat/filebeat.yml' 2>&1
        "----- Docker mount destinations -----"
        $c = @(docker inspect $id | ConvertFrom-Json)[0]
        $c.Mounts | Select-Object Type, Destination, RW | Format-Table -AutoSize
    } else { "FILEBEAT_NOT_RUNNING_OR_NOT_CREATED" }
}
$probe = @'
import socket
import errno

dns_targets = [("postgres",5432),("redis",6379),("elasticsearch",9200),("part3-api",8090),("cowrie",2222),("part2-web",8080)]
ip_targets = [("postgres (data net)", "172.22.0.2", 5432), ("redis (control net)", "172.20.0.2", 6379), ("part3-api (control net)", "172.20.0.3", 8090), ("part3-api (data net)", "172.22.0.3", 8090)]

print("--- 1. DNS RESOLUTION PROBES ---")
for host,port in dns_targets:
    try:
        ip=socket.gethostbyname(host)
        s=socket.create_connection((ip,port),timeout=2); s.close()
        print(f"{host}:{port} -> CONNECTED ({ip})")
    except Exception as exc:
        print(f"{host}:{port} -> BLOCKED_OR_UNRESOLVED ({type(exc).__name__}: {exc})")

print("--- 2. DIRECT IP TCP SOCKET PROBES ---")
for label, ip, port in ip_targets:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        s.connect((ip, port))
        print(f"[{label}] {ip}:{port} -> CONNECTED")
        s.close()
    except socket.timeout:
        print(f"[{label}] {ip}:{port} -> TIMEOUT")
    except ConnectionRefusedError as exc:
        print(f"[{label}] {ip}:{port} -> CONNECTION REFUSED ({exc})")
    except OSError as exc:
        err_name = errno.errorcode.get(exc.errno, "UNKNOWN")
        print(f"[{label}] {ip}:{port} -> NETWORK/HOST UNREACHABLE (OSError [{err_name}/{exc.errno}]: {exc})")
    except Exception as exc:
        print(f"[{label}] {ip}:{port} -> ERROR ({type(exc).__name__}: {exc})")
'@
Save-Text "11_CONTAINER_CONNECTIVITY_PROBES.txt" {
    foreach ($service in @("part2-web","part2-forwarder","part3-api","correlation")) {
        $id = Get-ServiceContainerId $service
        "===== SOURCE SERVICE: $service | CONTAINER: $id ====="
        if ($id) { $probe | docker exec -i $id python 2>&1 }
        else { "SERVICE_NOT_RUNNING_OR_NOT_CREATED" }
    }
}
Save-Text "12_WINDOWS_SENSOR_PROCESSES_AND_EVE_FILE.txt" {
    Get-CimInstance Win32_Process |
        Where-Object { $_.Name -match 'suricata|python|uv' -and $_.CommandLine -match 'suricata|live_sensor|ids_bridge\.collector' } |
        Select-Object Name, ProcessId, ExecutablePath | Format-Table -AutoSize
    $projectRoot = Split-Path -Parent (Split-Path -Parent $ComposeFile)
    $eve = Join-Path $projectRoot "part_05_IDS_ML_DETECTION\runtime\suricata-windows\eve.json"
    "EVE_PATH=$eve"
    if (Test-Path -LiteralPath $eve) {
        Get-Item -LiteralPath $eve | Select-Object FullName, Length, LastWriteTimeUtc | Format-List
    } else { "EVE_FILE_NOT_FOUND" }
}
@"
GÓI BẰNG CHỨNG KIẾN TRÚC MAA
CollectedAt=$(Get-Date -Format o)

Đây là truy vấn chỉ đọc: trạng thái Docker, network inspect, port binding,
Windows Firewall, Nginx/ModSecurity, Filebeat, connectivity probes và tiến trình sensor.
Script KHÔNG start/stop/restart container, không sửa config/firewall, không đọc .env/secret,
không gửi payload tấn công và không thay đổi dữ liệu nghiệp vụ.

Lưu ý: kết nối thất bại cần đọc cùng Network inspect; lỗi DNS đơn lẻ không phải bằng chứng duy nhất về firewall.
Docker stdout/stderr không đồng nghĩa ModSecurity audit.json đã được ingest.
"@ | Set-Content (Join-Path $outDir "README_EVIDENCE.txt") -Encoding UTF8

$zip = Join-Path $scriptDir "maa_architecture_evidence_$timestamp.zip"
Compress-Archive -Path (Join-Path $outDir "*") -DestinationPath $zip -Force
Write-Host "ĐÃ THU THẬP BẰNG CHỨNG (chỉ đọc)."
Write-Host "Thư mục: $outDir"
Write-Host "Gói ZIP: $zip"
Write-Host "Không có container hoặc cấu hình nào bị thay đổi."
