#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Dependencies,
    [string]$BuildDirectory,
    [string]$IntermediateDirectory,
    [string]$CMake,
    [ValidateRange(1, 64)][int]$Jobs = 4
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This build requires Windows and the x64 MSVC toolchain.' }

$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (!$Dependencies) { $Dependencies = Join-Path $source 'offline-dependencies' }
if (!$BuildDirectory) { $BuildDirectory = Join-Path $source 'build/offline-windows' }
$Dependencies = (Resolve-Path -LiteralPath $Dependencies).Path
$BuildDirectory = [IO.Path]::GetFullPath($BuildDirectory)
if (!$IntermediateDirectory) {
    # MSVC may reject a path to a Rust library even when Windows can open it.
    # Keep compiler intermediates shallow regardless of the archive location.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $identity = [Text.Encoding]::UTF8.GetBytes("$source|$Dependencies|$BuildDirectory")
        $shortId = [BitConverter]::ToString($sha.ComputeHash($identity), 0, 6).Replace('-', '').ToLowerInvariant()
    } finally { $sha.Dispose() }
    $IntermediateDirectory = Join-Path ([IO.Path]::GetTempPath()) "avs-$shortId"
}
$IntermediateDirectory = [IO.Path]::GetFullPath($IntermediateDirectory)
$vendor = Join-Path $Dependencies 'cargo'
$native = Join-Path $Dependencies 'x64-windows'
foreach ($directory in $vendor, (Join-Path $native 'include'), (Join-Path $native 'lib'), (Join-Path $native 'bin'), (Join-Path $native 'share')) {
    if (!(Test-Path -LiteralPath $directory -PathType Container)) { throw "Missing dependency directory: $directory" }
}

$cargo = (Get-Command cargo.exe -CommandType Application).Source
if (!$CMake) {
    $installed = Get-Command cmake.exe -CommandType Application -ErrorAction SilentlyContinue
    if ($installed) {
        $CMake = $installed.Source
    } else {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
        if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
            $visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            if ($visualStudio) { $CMake = Join-Path $visualStudio 'Common7/IDE/CommonExtensions/Microsoft/CMake/CMake/bin/cmake.exe' }
        }
    }
}
if (!$CMake -or !(Test-Path -LiteralPath $CMake -PathType Leaf)) {
    throw 'Install CMake or pass its full path with -CMake.'
}

function Invoke-BuildTool([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$([IO.Path]::GetFileName($Executable)) failed (exit $LASTEXITCODE)." }
}

New-Item -ItemType Directory -Force -Path $BuildDirectory | Out-Null
$cargoHome = Join-Path $IntermediateDirectory 'cargo-home'
$rustBuild = Join-Path $IntermediateDirectory 'rust'
$cppBuild = Join-Path $IntermediateDirectory 'cpp'
New-Item -ItemType Directory -Force -Path $cargoHome | Out-Null
# Use the vendor bundle even when the machine already has a populated Cargo cache.
$cargoConfig = Join-Path $cargoHome 'config.toml'
$vendorToml = $vendor.Replace('\', '/')
if ($vendorToml.IndexOf('"') -ge 0) { throw 'The dependency path contains an unsupported character.' }
$cargoSettings = @"
[net]
offline = true

[source.crates-io]
replace-with = "avscan-vendor"

[source.avscan-vendor]
directory = "$vendorToml"
"@
[IO.File]::WriteAllText($cargoConfig, $cargoSettings, [Text.UTF8Encoding]::new($false))

$oldCargoHome = $env:CARGO_HOME
$oldCargoOffline = $env:CARGO_NET_OFFLINE
$env:CARGO_HOME = $cargoHome
$env:CARGO_NET_OFFLINE = 'true'
Push-Location -LiteralPath $source
try {
    $common = @('build', '--offline', '--locked', '--release', '--target', 'x86_64-pc-windows-msvc', '--target-dir', $rustBuild, '--jobs', "$Jobs")
    Invoke-BuildTool $cargo ($common + @('--manifest-path', 'rust/Cargo.toml'))
    Invoke-BuildTool $cargo ($common + @('--manifest-path', 'rust/launcher/Cargo.toml'))
    Invoke-BuildTool $cargo ($common + @('--manifest-path', 'rust/app/Cargo.toml'))

    Invoke-BuildTool $CMake @('-S', $source, '-B', $cppBuild, '-A', 'x64',
        '-DAV_CAPI=ON', '-DAV_ARCHIVES=ON', "-DCMAKE_PREFIX_PATH=$native",
        '-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF', '-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF')
    Invoke-BuildTool $CMake @('--build', $cppBuild, '--config', 'Release', '--parallel', "$Jobs",
        '--target', 'avscan_module', 'proc_scanner', 'avscan_capi')
} finally {
    Pop-Location
    $env:CARGO_HOME = $oldCargoHome
    $env:CARGO_NET_OFFLINE = $oldCargoOffline
}

$package = Join-Path $BuildDirectory 'AVScan'
$bin = Join-Path $package 'bin'
$manifests = Join-Path $package 'manifests'
$database = Join-Path $package 'db'
New-Item -ItemType Directory -Force -Path $bin, $manifests, $database | Out-Null
$release = Join-Path $rustBuild 'x86_64-pc-windows-msvc/release'
foreach ($name in 'orchestrator', 'log-hunter', 'vuln-scanner', 'integrity-monitor', 'backup-verifier', 'windows-event-adapter', 'net-analyzer', 'avscan-log-decrypt') {
    Copy-Item -LiteralPath (Join-Path $release "$name.exe") -Destination $bin -Force
}
foreach ($name in 'avscan-app', 'avscan-launcher') {
    Copy-Item -LiteralPath (Join-Path $release "$name.exe") -Destination $package -Force
}
foreach ($name in 'proc-scanner.exe', 'avscan-module.exe', 'avscan_capi.dll') {
    Copy-Item -LiteralPath (Join-Path $cppBuild "Release/$name") -Destination $bin -Force
}
Get-ChildItem -LiteralPath (Join-Path $native 'bin') -Filter '*.dll' -File | Copy-Item -Destination $bin -Force
foreach ($module in 'antivirus', 'backup_verifier', 'integrity_monitor', 'log_hunter', 'net_analyzer', 'proc_scanner', 'vuln_scanner', 'windows_event_adapter') {
    Copy-Item -LiteralPath (Join-Path $source "rust/modules/$module/module.json") -Destination (Join-Path $manifests "$module.json") -Force
}
Copy-Item -LiteralPath (Join-Path $source 'db/signatures.db') -Destination $database -Force
Copy-Item -LiteralPath (Join-Path $source 'rust/launcher/dist/README.txt') -Destination $package -Force
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'test-offline-windows.ps1') -Destination $package -Force
foreach ($file in 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'RELEASE.md', 'docs/UNIVERSITY_GUIDE.md') {
    Copy-Item -LiteralPath (Join-Path $source $file) -Destination $package -Force
}
& (Join-Path $PSScriptRoot 'collect-third-party-notices.ps1') -Dependencies $Dependencies -Archive (Join-Path $package 'THIRD-PARTY-NOTICES.zip')

$archive = Join-Path $BuildDirectory 'AVScan-Windows-x64.zip'
Compress-Archive -LiteralPath $package -DestinationPath $archive -Force
Write-Output $archive
