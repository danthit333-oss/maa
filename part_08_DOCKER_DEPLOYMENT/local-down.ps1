[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$projectDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $projectDirectory
try {
    # Keep named volumes so captured data survives the restart.
    docker compose down
}
finally {
    Pop-Location
}
