param([switch]$Run)

$ErrorActionPreference = 'Stop'
$RepositoryRoot = Split-Path -Parent $PSScriptRoot

Push-Location $RepositoryRoot
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Install current stable Rust and the Visual Studio C++ build tools, then run this script again.'
    }

    & cargo build --locked --release --features gui --bin vol-rs-gui
    if ($LASTEXITCODE -ne 0) {
        throw "The GUI build failed (exit code $LASTEXITCODE)."
    }

    $Executable = Join-Path $RepositoryRoot 'target\release\vol-rs-gui.exe'
    Write-Host "Built: $Executable"
    if ($Run) {
        Start-Process -FilePath $Executable -WorkingDirectory $RepositoryRoot
    }
}
finally {
    Pop-Location
}
