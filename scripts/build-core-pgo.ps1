<#
.SYNOPSIS
Reusable 2-stage LLVM PGO builder for Nexus Core on Windows x64 (x86_64-windows-msvc).
Preserves -Oz + LTO + PGO for full (profile-sidecar) or -ClientOnly builds.
PGO compiler/linker flags are injected natively by build.mcpp via NEXUS_PGO_GENERATE / NEXUS_PGO_USE.

.EXAMPLE
  .\scripts\build-core-pgo.ps1 -Out target\windows-x64\nexus.exe
  .\scripts\build-core-pgo.ps1 -ClientOnly -Out target\windows-x64\nexus-client.exe
#>
param(
    [ValidateSet("release", "size", "speed")]
    [string]$Profile = "release",
    [switch]$ClientOnly,
    [switch]$NoPgo,
    [switch]$Offline,
    [switch]$NoVerify,
    [switch]$DryRun,
    [string]$Out = "",
    [string]$McppHome = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRootFwd = $RepoRoot -replace '\\', '/'
if (-not $Out) {
    $Out = Join-Path $RepoRoot $(if ($ClientOnly) { "target\windows-x64\nexus-client.exe" } else { "target\windows-x64\nexus.exe" })
}
if (-not [System.IO.Path]::IsPathRooted($Out)) {
    $Out = Join-Path (Get-Location).Path $Out
}
if (-not $McppHome) {
    $McppHome = if ($env:MCPP_HOME) { $env:MCPP_HOME } else { Join-Path $HOME ".mcpp" }
}

if ($DryRun) {
    Write-Host "Nexus Windows x64 PGO build plan:"
    Write-Host "  target:      x86_64-windows-msvc"
    Write-Host "  profile:     $Profile (-Oz + LTO when release/size)"
    Write-Host "  client-only: $($ClientOnly.IsPresent)"
    Write-Host "  pgo:         $(-not $NoPgo.IsPresent) (native build.mcpp NEXUS_PGO_GENERATE -> train -> llvm-profdata -> NEXUS_PGO_USE)"
    Write-Host "  manifest:    $RepoRoot\mcpp\windows-x64\mcpp.toml"
    Write-Host "  out:         $Out"
    exit 0
}

function Write-ClientOnlyWindowsManifest([string]$StagePkg) {
    New-Item -ItemType Directory -Force -Path $StagePkg | Out-Null
    $manifest = @"
[package]
name = "nexus-windows-x64"
version = "0.1.0"
standard = "c++26"
mcpp = ">=2026.12.13.2"

[toolchain]
default = "llvm@23.1.6"

[target.x86_64-windows-msvc]
sysroot = "msvc@system"

[indices]
default = { path = "$RepoRootFwd/3rdparty/mcpp-index" }

[dependencies]
nexus = { path = "$RepoRootFwd", default-features = false, features = [
    "client-only", "http-connect-tls", "quic-sniff",
    "vless-client", "xhttp-vless-client", "grpc-vless-client",
    "trojan-client", "ss2022-client", "anytls-client",
    "hy2-client", "tuic-client", "masque-ip-endpoint",
    "wireguard-outbound", "snell", "shadowtls-proxy", "ssh", "naive-client", "openvpn", "openconnect",
    "tls-resumption-client", "quic-resumption-client", "tls-certificate-compression",
    "dns-https", "dns-quic-resumption", "dns-https3", "dns-fakeip", "dns-response",
    "http-client-h2", "http-client-h3", "srs", "control-http-json",
] }

[build]
lock_wait = "5m"
# Disable Clang's reduced BMI on MSVC ABI so diamond module imports do not lose
# implicitly-synthesized field destructors (MicrosoftCXXABI::EmitDestructorCall crash).
dialect_cxxflags = ["-fno-modules-reduced-bmi"]
sources = []

[profile.release]
opt = "z"
lto = true
strip = true

[profile.size]
opt = "z"
lto = true
strip = true

[profile.speed]
opt = 3
lto = true
strip = true

[profile.pgo-gen]
opt = "z"
lto = false
strip = false

[targets.nexus]
kind = "bin"
main = { from = "nexus/nexus-cli" }
"@
    Set-Content -Path (Join-Path $StagePkg "mcpp.toml") -Value $manifest -Encoding UTF8
}

function Invoke-McppWindowsBuild([string]$PkgDir, [string]$DestExe, [string]$PgoMode, [string]$PgoPath, [string]$LogPath) {
    $stageProfile = if ($PgoMode -eq "generate" -and ($Profile -eq "release" -or $Profile -eq "size")) { "pgo-gen" } else { $Profile }
    $args = @()
    if ($Offline) { $args += "--offline" }
    $args += @("build", "--profile", $stageProfile, "--print-fingerprint", "--cache=off", "nexus")
    $prevHome = $env:MCPP_HOME
    $prevGen = $env:NEXUS_PGO_GENERATE
    $prevUse = $env:NEXUS_PGO_USE
    $env:MCPP_HOME = $McppHome
    $env:NEXUS_PGO_GENERATE = if ($PgoMode -eq "generate") { $PgoPath } else { "" }
    $env:NEXUS_PGO_USE = if ($PgoMode -eq "use") { $PgoPath } else { "" }
    Push-Location $PkgDir
    try {
        & mcpp @args 2>&1 | Tee-Object -FilePath $LogPath
        if ($LASTEXITCODE -ne 0 -and (Select-String -Path $LogPath -Pattern 'PLEASE submit a bug report|Exception Code: 0xC0000005' -Quiet)) {
            Write-Warning "Transient clang++ crash detected; retrying incremental mcpp build once..."
            & mcpp @args 2>&1 | Tee-Object -FilePath $LogPath
        }
        if ($LASTEXITCODE -ne 0) { throw "mcpp build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
        $env:MCPP_HOME = $prevHome
        $env:NEXUS_PGO_GENERATE = $prevGen
        $env:NEXUS_PGO_USE = $prevUse
    }
    $lineageMatch = Select-String -Path $LogPath -Pattern '^Lineage:\s+(\S+)' | Select-Object -First 1
    if (-not $lineageMatch) { throw "Failed to extract mcpp Lineage from $LogPath" }
    $lineage = $lineageMatch.Matches[0].Groups[1].Value
    $built = Get-ChildItem -Path (Join-Path $PkgDir "target") -Recurse -Filter "nexus.exe" |
        Where-Object { $_.FullName -match [regex]::Escape($lineage) } | Select-Object -First 1
    if (-not $built) { throw "Built nexus.exe not found for lineage $lineage" }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $DestExe) | Out-Null
    Copy-Item -Force $built.FullName $DestExe
}

function Find-LlvmProfdata([string]$OrigReg) {
    $managed = Join-Path $OrigReg "data\xpkgs\xim-x-llvm\23.1.6\bin\llvm-profdata.exe"
    if (Test-Path $managed -PathType Leaf) { return $managed }
    $cmd = Get-Command llvm-profdata -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "llvm-profdata.exe not found in managed mcpp LLVM or PATH"
}

$workRoot = Join-Path $RepoRoot ("target\pgo-win-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $workRoot | Out-Null
try {
    $origReg = Join-Path $McppHome "registry"
    $pkgDir = if ($ClientOnly) {
        $staged = Join-Path $workRoot "pkg-client-only"
        Write-ClientOnlyWindowsManifest $staged
        $staged
    } else {
        Join-Path $RepoRoot "mcpp\windows-x64"
    }

    if ($NoPgo) {
        Invoke-McppWindowsBuild $pkgDir $Out "none" "" (Join-Path $workRoot "mcpp-build.log")
    } else {
        $profrawDir = Join-Path $workRoot "profraw"
        $stage1Exe = Join-Path $workRoot "nexus-pgo-gen.exe"
        $mergedProf = Join-Path $workRoot "merged.profdata"
        New-Item -ItemType Directory -Force -Path $profrawDir | Out-Null

        Write-Host "==> [Windows PGO 1/3] Building Stage 1 instrumented nexus.exe via build.mcpp..."
        Invoke-McppWindowsBuild $pkgDir $stage1Exe "generate" $profrawDir (Join-Path $workRoot "mcpp-gen.log")

        Write-Host "==> [Windows PGO 2/3] Running cross-platform loopback PGO training workload..."
        $py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
        $trainArgs = @((Join-Path $RepoRoot "scripts\pgo-train-loopback.py"), $stage1Exe, "--profraw-dir", $profrawDir)
        if ($ClientOnly) { $trainArgs += "--client-only" }
        & $py @trainArgs
        if ($LASTEXITCODE -ne 0) { throw "PGO loopback training failed with exit code $LASTEXITCODE" }

        $profdataBin = Find-LlvmProfdata $origReg
        $profrawFiles = Get-ChildItem -Path $profrawDir -Filter "*.profraw" | Where-Object { $_.Length -gt 0 }
        if ($profrawFiles.Count -eq 0) { throw "Zero non-empty .profraw files generated in $profrawDir" }
        & $profdataBin merge "-output=$mergedProf" @($profrawFiles.FullName)
        if ($LASTEXITCODE -ne 0) { throw "llvm-profdata merge failed with exit code $LASTEXITCODE" }

        Write-Host "==> [Windows PGO 3/3] Building Stage 2 PGO-optimized nexus.exe ($Profile + LTO + PGO)..."
        Invoke-McppWindowsBuild $pkgDir $Out "use" $mergedProf (Join-Path $workRoot "mcpp-use.log")
    }

    if (-not $NoVerify) {
        & $Out --version --json
        if ($LASTEXITCODE -ne 0) { throw "nexus.exe --version --json failed" }
        $helpText = (& $Out --help) | Out-String
        if ($helpText -notmatch 'usage: nexus') { throw "nexus.exe --help missing usage banner" }
    }
    Write-Host "==> Built: $Out"
} finally {
    if (Test-Path $workRoot) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $workRoot }
}
