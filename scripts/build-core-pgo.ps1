<#
.SYNOPSIS
Reusable 2-stage LLVM PGO builder for Nexus Core on Windows x64 (x86_64-windows-msvc).
PGO compiler/linker flags are injected natively by build.mcpp via NEXUS_PGO_GENERATE / NEXUS_PGO_USE.

.EXAMPLE
  .\scripts\build-core-pgo.ps1 -Out target\windows-x64\nxd.exe
#>
param(
    [switch]$NoPgo,
    [ValidateSet("ci", "pgo-gen")][string]$BuildProfile,
    [string]$PgoGenerate = "",
    [switch]$Offline,
    [switch]$NoVerify,
    [switch]$DryRun,
    [string]$Out = "",
    [string]$McppHome = ""
)

$ErrorActionPreference = "Stop"
if ($NoPgo -and $PgoGenerate) { throw "-NoPgo and -PgoGenerate are mutually exclusive" }
if ($BuildProfile -and ($NoPgo -or $PgoGenerate -or $env:NEXUS_PGO_STAGE1_DIR)) {
    throw "-BuildProfile is for a single CI build without PGO training"
}
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$manifestDir = "mcpp/windows-x64"
$pkgDir = Join-Path $RepoRoot $manifestDir
if (-not $Out) {
    $Out = Join-Path $RepoRoot "target\windows-x64\nxd.exe"
}
if (-not [System.IO.Path]::IsPathRooted($Out)) {
    $Out = Join-Path (Get-Location) $Out
}
if (-not $McppHome) {
    $McppHome = if ($env:MCPP_HOME) { $env:MCPP_HOME } else { Join-Path $HOME ".mcpp" }
}

if ($DryRun) {
    Write-Host "Nexus Windows x64 PGO build plan:"
    Write-Host "  target:      x86_64-windows-msvc"
    $stageProfile = if ($BuildProfile) { $BuildProfile } elseif ($PgoGenerate) { "pgo-gen" } else { "release (-O3 + LTO)" }
    Write-Host "  profile:     $stageProfile"
    Write-Host "  pgo:         $(-not ($NoPgo -or $BuildProfile)) (native build.mcpp NEXUS_PGO_GENERATE -> train -> llvm-profdata -> NEXUS_PGO_USE)"
    if ($PgoGenerate) { Write-Host "  generate:    $PgoGenerate (Stage 1 only)" }
    Write-Host "  manifest:    $pkgDir\mcpp.toml"
    Write-Host "  out:         $Out"
    Write-Host "  modules:     packaging/protocol-modules.list (Windows DLLs alongside the core)"
    exit 0
}

$py = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
$moduleBuilder = Join-Path $RepoRoot "scripts/build-protocol-modules.py"
$record = Join-Path $pkgDir "target/.last-result.json"
$moduleNames = @(& $py $moduleBuilder --platform windows --list)
if ($LASTEXITCODE -ne 0 -or !$moduleNames.Count) { throw "Cannot read Windows protocol module list" }

function Assert-WindowsCore([string]$Exe) {
    $core = Get-Item -LiteralPath $Exe
    if ($core.PSIsContainer -or !$core.Length) { throw "Invalid Windows executable $Exe" }
    foreach ($name in $moduleNames) {
        $dll = Get-Item -LiteralPath (Join-Path $core.DirectoryName $name)
        if ($dll.PSIsContainer -or !$dll.Length) { throw "Invalid Windows protocol DLL $name" }
    }
}

function Invoke-McppWindowsBuild([string]$PkgDir, [string]$DestExe, [string]$PgoMode, [string]$PgoPath, [string]$LogPath) {
    $stageProfile = if ($BuildProfile) { $BuildProfile } elseif ($PgoMode -eq "generate") { "pgo-gen" } else { "release" }
    # Keep completed objects for a crash retry.
    $buildArgs = @()
    if ($Offline) { $buildArgs += "--offline" }
    $buildArgs += @("build", "--target", "x86_64-windows-msvc", "--profile", $stageProfile, "--cache=local")
    if ($BuildProfile) { $buildArgs += "--strict" }
    $prevHome = $env:MCPP_HOME
    $prevGen = $env:NEXUS_PGO_GENERATE
    $prevUse = $env:NEXUS_PGO_USE
    $env:MCPP_HOME = $McppHome
    $env:NEXUS_PGO_GENERATE = if ($PgoMode -eq "generate") { $PgoPath } else { "" }
    $env:NEXUS_PGO_USE = if ($PgoMode -eq "use") { $PgoPath } else { "" }
    Push-Location $PkgDir
    try {
        & mcpp @buildArgs nxd 2>&1 | Tee-Object -FilePath $LogPath
        if ($LASTEXITCODE -ne 0 -and (Select-String -Path $LogPath -Pattern 'PLEASE submit a bug report|Exception Code: 0xC0000005' -Quiet)) {
            Write-Warning "Clang crashed. Retrying unfinished steps once with one compiler process."
            & mcpp @buildArgs --jobs 1 nxd 2>&1 | Tee-Object -FilePath $LogPath
        }
        if ($LASTEXITCODE -ne 0) { throw "mcpp build failed with exit code $LASTEXITCODE" }
        $last = (Get-Content -LiteralPath $record -Raw | ConvertFrom-Json).data
        $result = (Get-Content -LiteralPath $last.result -Raw | ConvertFrom-Json).data
        $programs = @($result.artifacts | Where-Object { $_.name -eq "nxd" -and $_.kind -eq "bin" })
        if ($last.status -ne "ok" -or $result.status -ne "ok" -or $result.configuration.profile -ne $stageProfile -or
            $programs.Count -ne 1) { throw "Expected one nxd.exe in the successful $stageProfile build" }
        $built = (Get-Item -LiteralPath $programs[0].path).FullName
        $directory = Split-Path -Parent $DestExe
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
        if ($PgoMode -eq "use") {
            # Only the host was instrumented. Carry over exactly the DLLs
            # used during training, including their private static runtimes.
            foreach ($name in $moduleNames) {
                $dll = (Get-Item -LiteralPath (Join-Path $stage1Modules $name)).FullName
                $dest = Join-Path $directory $name
                if ($dll -ne $dest) { Copy-Item -Force -LiteralPath $dll -Destination $dest }
            }
        } else {
            & $py $moduleBuilder --platform windows --mcpp-result $record --out-dir $directory
            if ($LASTEXITCODE -ne 0) { throw "Windows protocol DLL compilation failed" }
        }
        if ($built -ne $DestExe) { Copy-Item -Force -LiteralPath $built -Destination $DestExe }
        Assert-WindowsCore $DestExe
    } finally {
        Pop-Location
        $env:MCPP_HOME = $prevHome
        $env:NEXUS_PGO_GENERATE = $prevGen
        $env:NEXUS_PGO_USE = $prevUse
    }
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
    } elseif ($NoPgo -or $BuildProfile) {
        Invoke-McppWindowsBuild $pkgDir $Out "none" "" (Join-Path $workRoot "mcpp-build.log")
    } else {
        $profrawDir = Join-Path $workRoot "profraw"
        $stage1Exe = Join-Path $workRoot "nxd.exe"
        $mergedProf = Join-Path $workRoot "merged.profdata"
        New-Item -ItemType Directory -Force -Path $profrawDir | Out-Null

        if ($env:NEXUS_PGO_STAGE1_DIR) {
            $stage1Exe = Join-Path $env:NEXUS_PGO_STAGE1_DIR "nxd.exe"
            Assert-WindowsCore $stage1Exe
        } else {
            Write-Host "==> [Windows PGO 1/3] Building Stage 1 instrumented nxd.exe via build.mcpp..."
            Invoke-McppWindowsBuild $pkgDir $stage1Exe "generate" $profrawDir (Join-Path $workRoot "mcpp-gen.log")
        }

        $stage1Modules = (Get-Item -LiteralPath $stage1Exe).DirectoryName
        Write-Host "==> [Windows PGO 2/3] Running cross-platform loopback PGO training workload..."
        $trainArgs = @((Join-Path $RepoRoot "scripts\pgo-train-loopback.py"), $stage1Exe, "--profraw-dir", $profrawDir)
        & $py @trainArgs
        if ($LASTEXITCODE -ne 0) { throw "PGO loopback training failed with exit code $LASTEXITCODE" }

        $profdataBin = Find-LlvmProfdata $origReg
        & $py (Join-Path $RepoRoot "scripts\pgo_profiles.py") $profdataBin $profrawDir $mergedProf
        if ($LASTEXITCODE -ne 0) { throw "PGO profile verification failed with exit code $LASTEXITCODE" }

        Write-Host "==> [Windows PGO 3/3] Building release nxd.exe (-O3 + LTO + PGO)..."
        Invoke-McppWindowsBuild $pkgDir $Out "use" $mergedProf (Join-Path $workRoot "mcpp-use.log")
    }

    if (-not $NoVerify) {
        & $Out --version --json
        if ($LASTEXITCODE -ne 0) { throw "nxd.exe --version --json failed" }
        $helpText = (& $Out --help) | Out-String
        $program = "nxd"
        if ($helpText -notmatch "usage: $program ") { throw "$program.exe --help missing usage banner" }
    }
    Write-Host "==> Built: $Out"
} finally {
    if (Test-Path $workRoot) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $workRoot }
}
