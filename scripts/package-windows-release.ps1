<#
.SYNOPSIS
Packages Windows release archives with strict Standalone Core vs Desktop GUI separation:
  1. nexus-<ver>-windows-amd64.zip         (PGO full nxd.exe + install-service.ps1 + C ABI header)
  2. nexus-desktop-<ver>-windows-amd64.zip (nxui.exe + private client-only nxp.exe + optional slint_cpp.dll / nexus-tun-helper.exe)
#>
param(
    [string]$CoreBinary = "",
    [string]$ClientBinary = "",
    [string]$DesktopBinary = "",
    [string]$TunHelperBinary = "",
    [string]$SlintDll = "",
    [string]$Version = "0.1.0",
    [string]$OutputDir = "dist"
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CleanVer = $Version.TrimStart('v')
$OutFull = if ([System.IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $RepoRoot $OutputDir }
New-Item -ItemType Directory -Force -Path $OutFull | Out-Null

if (-not $CoreBinary -and -not $DesktopBinary) {
    throw "Provide -CoreBinary and/or -DesktopBinary"
}
if ($DesktopBinary -and (-not $ClientBinary -or -not (Test-Path $ClientBinary -PathType Leaf))) {
    throw "Desktop bundle requires -ClientBinary pointing to the private nxp.exe"
}

function Write-ZipAndSha([string]$StageDir, [string]$ArchiveBaseName) {
    $ZipPath = Join-Path $OutFull "$ArchiveBaseName.zip"
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath
    $Hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path "$ZipPath.sha256" -Value "$Hash  $ArchiveBaseName.zip" -Encoding Ascii
    Write-Host "Packaged $ZipPath (sha256=$Hash)"
}

if ($CoreBinary) {
    if (-not (Test-Path $CoreBinary -PathType Leaf)) { throw "nxd.exe not found at $CoreBinary" }
    $PkgName = "nexus-$CleanVer-windows-amd64"
    $StageRoot = Join-Path $RepoRoot "target/pkg-win/$PkgName"
    if (Test-Path $StageRoot) { Remove-Item -Recurse -Force $StageRoot }
    New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null

    Copy-Item $CoreBinary (Join-Path $StageRoot "nxd.exe")
    $HeaderFile = Join-Path $RepoRoot "include/nexus/core_c_api.h"
    if (Test-Path $HeaderFile) {
        $IncDir = Join-Path $StageRoot "include/nexus"
        New-Item -ItemType Directory -Force -Path $IncDir | Out-Null
        Copy-Item $HeaderFile (Join-Path $IncDir "core_c_api.h")
        Copy-Item (Join-Path $RepoRoot "include/nexus/protocol_plugin.h") $IncDir
        Copy-Item (Join-Path $RepoRoot "include/nexus/protocol_buffer.h") $IncDir
        Copy-Item (Join-Path $RepoRoot "include/nexus/protocol_datagram.h") $IncDir
        Copy-Item (Join-Path $RepoRoot "include/nexus/protocol_runtime.h") $IncDir
    }
    $SvcHelper = Join-Path $RepoRoot "packaging/windows/install-service.ps1"
    if (Test-Path $SvcHelper) { Copy-Item $SvcHelper (Join-Path $StageRoot "install-service.ps1") }
    $SampleCfg = Join-Path $RepoRoot "docs/configuration/examples/paired/client.kdl"
    if (Test-Path $SampleCfg) { Copy-Item $SampleCfg (Join-Path $StageRoot "client.example.kdl") }
    $Readme = Join-Path $RepoRoot "packaging/README.md"
    if (Test-Path $Readme) { Copy-Item $Readme (Join-Path $StageRoot "README.md") }

    Write-ZipAndSha $StageRoot $PkgName
    Remove-Item -Recurse -Force $StageRoot
}

if ($DesktopBinary) {
    if (-not (Test-Path $DesktopBinary -PathType Leaf)) { throw "nxui.exe not found at $DesktopBinary" }

    $DPkgName = "nexus-desktop-$CleanVer-windows-amd64"
    $DStageRoot = Join-Path $RepoRoot "target/pkg-win/$DPkgName"
    if (Test-Path $DStageRoot) { Remove-Item -Recurse -Force $DStageRoot }
    New-Item -ItemType Directory -Force -Path $DStageRoot | Out-Null

    Copy-Item $DesktopBinary (Join-Path $DStageRoot "nxui.exe")
    Copy-Item $ClientBinary (Join-Path $DStageRoot "nxp.exe")

    $DesktopDir = Split-Path -Parent (Resolve-Path $DesktopBinary).Path
    $ResolvedHelper = if ($TunHelperBinary) { $TunHelperBinary } else { Join-Path $DesktopDir "nexus-tun-helper.exe" }
    if ($ResolvedHelper -and (Test-Path $ResolvedHelper -PathType Leaf)) {
        Copy-Item $ResolvedHelper (Join-Path $DStageRoot "nexus-tun-helper.exe")
    }
    $ResolvedSlint = if ($SlintDll) { $SlintDll } else { Join-Path $DesktopDir "slint_cpp.dll" }
    if ($ResolvedSlint -and (Test-Path $ResolvedSlint -PathType Leaf)) {
        Copy-Item $ResolvedSlint (Join-Path $DStageRoot "slint_cpp.dll")
    }
    $Readme = Join-Path $RepoRoot "packaging/README.md"
    if (Test-Path $Readme) { Copy-Item $Readme (Join-Path $DStageRoot "README.md") }

    Write-ZipAndSha $DStageRoot $DPkgName
    Remove-Item -Recurse -Force $DStageRoot
}
