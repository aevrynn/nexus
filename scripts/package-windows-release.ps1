<#
.SYNOPSIS
Packages Windows release archives with strict Standalone Core vs Desktop GUI separation:
  1. nexus-<ver>-windows-amd64.zip         (nxd.exe + protocol DLLs + install-service.ps1 + plugin SDK)
  2. nexus-desktop-<ver>-windows-amd64.zip (nxui.exe + private nxd.exe + protocol DLLs + optional slint_cpp.dll / nexus-tun-helper.exe)
#>
param(
    [string]$CoreBinary = "",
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

if (-not $CoreBinary) { throw "Provide -CoreBinary" }

# Keep the offline packager independent of the build toolchain. The service
# runs from the extracted directory, with its protocol DLLs next to nxd.exe.
$Core = Get-Item -LiteralPath $CoreBinary
if ($Core.PSIsContainer -or !$Core.Length) { throw "Invalid core binary $CoreBinary" }
$Manifest = Join-Path $RepoRoot "packaging/protocol-modules.list"
$Modules = @{}
foreach ($line in Get-Content -LiteralPath $Manifest) {
    if ($line -cnotmatch '^[a-z0-9]+( [a-z0-9-]+)+$') { throw "Invalid protocol manifest entry $line" }
    $name, $platforms = $line -split ' '
    if ($platforms -notcontains "windows") { continue }
    $filename = "nxd-$name.dll"
    if ($Modules.ContainsKey($filename)) { throw "Duplicate Windows module $filename" }
    $dll = Get-Item -LiteralPath (Join-Path $Core.DirectoryName $filename)
    if ($dll.PSIsContainer -or !$dll.Length) { throw "Invalid Windows module $filename" }
    $Modules[$filename] = $dll
}
if (!$Modules.Count) { throw "No Windows modules selected in $Manifest" }

function Copy-WindowsCore([string]$Directory) {
    Copy-Item -LiteralPath $Core.FullName -Destination (Join-Path $Directory "nxd.exe")
    foreach ($name in $Modules.Keys) {
        Copy-Item -LiteralPath ($Modules[$name].FullName) -Destination (Join-Path $Directory $name)
    }
}

function Write-ZipAndSha([string]$StageDir, [string]$ArchiveBaseName) {
    $ZipPath = Join-Path $OutFull "$ArchiveBaseName.zip"
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath
    $Hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path "$ZipPath.sha256" -Value "$Hash  $ArchiveBaseName.zip" -Encoding Ascii
    Write-Host "Packaged $ZipPath (sha256=$Hash)"
}

$PkgName = "nexus-$CleanVer-windows-amd64"
$StageRoot = Join-Path $RepoRoot "target/pkg-win/$PkgName"
if (Test-Path $StageRoot) { Remove-Item -Recurse -Force $StageRoot }
New-Item -ItemType Directory -Force -Path $StageRoot | Out-Null

Copy-WindowsCore $StageRoot
$IncDir = Join-Path $StageRoot "include/nexus"
New-Item -ItemType Directory -Force -Path $IncDir | Out-Null
foreach ($pattern in "core_c_api.h", "protocol_*.h", "protocol_*.hpp", "*.cppm") {
    Copy-Item -Path (Join-Path $RepoRoot "include/nexus/$pattern") -Destination $IncDir
}
$SvcHelper = Join-Path $RepoRoot "packaging/windows/install-service.ps1"
Copy-Item -LiteralPath $SvcHelper -Destination (Join-Path $StageRoot "install-service.ps1")
$SampleCfg = Join-Path $RepoRoot "docs/configuration/examples/paired/client.kdl"
if (Test-Path $SampleCfg) { Copy-Item $SampleCfg (Join-Path $StageRoot "client.example.kdl") }
$Readme = Join-Path $RepoRoot "packaging/README.md"
if (Test-Path $Readme) { Copy-Item $Readme (Join-Path $StageRoot "README.md") }

Write-ZipAndSha $StageRoot $PkgName
Remove-Item -Recurse -Force $StageRoot

if ($DesktopBinary) {
    if (-not (Test-Path $DesktopBinary -PathType Leaf)) { throw "nxui.exe not found at $DesktopBinary" }

    $DPkgName = "nexus-desktop-$CleanVer-windows-amd64"
    $DStageRoot = Join-Path $RepoRoot "target/pkg-win/$DPkgName"
    if (Test-Path $DStageRoot) { Remove-Item -Recurse -Force $DStageRoot }
    New-Item -ItemType Directory -Force -Path $DStageRoot | Out-Null

    Copy-Item $DesktopBinary (Join-Path $DStageRoot "nxui.exe")
    Copy-WindowsCore $DStageRoot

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
