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
    [string]$PgoGenerate = "",
    [switch]$Offline,
    [switch]$NoVerify,
    [switch]$DryRun,
    [string]$Out = "",
    [string]$McppHome = ""
)

$ErrorActionPreference = "Stop"
if ($NoPgo -and $PgoGenerate) { throw "-NoPgo and -PgoGenerate are mutually exclusive" }
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$manifestDir = if ($ClientOnly) { "mcpp/desktop-client" } else { "mcpp/windows-x64" }
$pkgDir = Join-Path $RepoRoot $manifestDir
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
    if ($PgoGenerate) { Write-Host "  generate:    $PgoGenerate (Stage 1 only)" }
    Write-Host "  manifest:    $pkgDir\mcpp.toml"
    Write-Host "  out:         $Out"
    exit 0
}

function Invoke-McppWindowsBuild([string]$PkgDir, [string]$DestExe, [string]$PgoMode, [string]$PgoPath, [string]$LogPath) {
    $stageProfile = if ($PgoMode -eq "generate" -and ($Profile -eq "release" -or $Profile -eq "size")) { "pgo-gen" } else { $Profile }
    # Keep completed objects for a crash retry. --cache=off clears the whole lineage.
    $buildArgs = @()
    if ($Offline) { $buildArgs += "--offline" }
    $buildArgs += @("build", "--profile", $stageProfile, "--print-fingerprint", "--cache=local")
    $prevHome = $env:MCPP_HOME
    $prevGen = $env:NEXUS_PGO_GENERATE
    $prevUse = $env:NEXUS_PGO_USE
    $env:MCPP_HOME = $McppHome
    $env:NEXUS_PGO_GENERATE = if ($PgoMode -eq "generate") { $PgoPath } else { "" }
    $env:NEXUS_PGO_USE = if ($PgoMode -eq "use") { $PgoPath } else { "" }
    Push-Location $PkgDir
    try {
        & mcpp @buildArgs nexus 2>&1 | Tee-Object -FilePath $LogPath
        if ($LASTEXITCODE -ne 0 -and (Select-String -Path $LogPath -Pattern 'PLEASE submit a bug report|Exception Code: 0xC0000005' -Quiet)) {
            Write-Warning "Clang crashed. Retrying unfinished steps once with one compiler process."
            & mcpp @buildArgs --jobs 1 nexus 2>&1 | Tee-Object -FilePath $LogPath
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
    if ($PgoGenerate) {
        $samples = New-Item -ItemType Directory -Force -Path $PgoGenerate
        Invoke-McppWindowsBuild $pkgDir $Out "generate" $samples.FullName (Join-Path $workRoot "mcpp-gen.log")
    } elseif ($NoPgo) {
        Invoke-McppWindowsBuild $pkgDir $Out "none" "" (Join-Path $workRoot "mcpp-build.log")
    } else {
        $profrawDir = Join-Path $workRoot "profraw"
        $stage1Exe = Join-Path $workRoot "nexus-pgo-gen.exe"
        $mergedProf = Join-Path $workRoot "merged.profdata"
        New-Item -ItemType Directory -Force -Path $profrawDir | Out-Null

        $server = $env:NEXUS_PGO_SERVER
        if ($env:NEXUS_PGO_STAGE1_DIR) {
            $stage1Exe = Join-Path $env:NEXUS_PGO_STAGE1_DIR "nexus.exe"
            if ($ClientOnly) {
                $server = $stage1Exe
                $stage1Exe = Join-Path $env:NEXUS_PGO_STAGE1_DIR "nexus-client.exe"
            }
        } else {
            Write-Host "==> [Windows PGO 1/3] Building Stage 1 instrumented nexus.exe via build.mcpp..."
            Invoke-McppWindowsBuild $pkgDir $stage1Exe "generate" $profrawDir (Join-Path $workRoot "mcpp-gen.log")
        }

        Write-Host "==> [Windows PGO 2/3] Running cross-platform loopback PGO training workload..."
        $py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
        $trainArgs = @((Join-Path $RepoRoot "scripts\pgo-train-loopback.py"), $stage1Exe, "--profraw-dir", $profrawDir)
        if ($ClientOnly) { $trainArgs += "--client-only" }
        if ($server) { $trainArgs += @("--server-binary", $server) }
        & $py @trainArgs
        if ($LASTEXITCODE -ne 0) { throw "PGO loopback training failed with exit code $LASTEXITCODE" }

        $profdataBin = Find-LlvmProfdata $origReg
        & $py (Join-Path $RepoRoot "scripts\pgo_profiles.py") $profdataBin $profrawDir $mergedProf
        if ($LASTEXITCODE -ne 0) { throw "PGO profile verification failed with exit code $LASTEXITCODE" }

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
