param(
    [Parameter(Mandatory = $true)]
    [string]$Destination
)

$ErrorActionPreference = "Stop"
$targetRoot = [System.IO.Path]::GetFullPath($Destination)
if (-not (Test-Path -LiteralPath $targetRoot)) {
    New-Item -ItemType Directory -Path $targetRoot | Out-Null
}
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$target = Join-Path $targetRoot "honeypot-$stamp.sql"

docker compose exec -T postgres pg_dump -U honeypot -d honeypot | Set-Content -LiteralPath $target -Encoding UTF8
Write-Output "PostgreSQL backup written to $target"
