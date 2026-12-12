#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Dependencies,
    [Parameter(Mandatory)][string]$Archive
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Dependencies = (Resolve-Path -LiteralPath $Dependencies).Path
$Archive = [IO.Path]::GetFullPath($Archive)
$stream = [IO.File]::Open($Archive, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
$zip = [IO.Compression.ZipArchive]::new($stream, [IO.Compression.ZipArchiveMode]::Create)

function Add-Notices([string]$Folder, [string]$Prefix, [switch]$Cargo) {
    $base = (Resolve-Path -LiteralPath $Folder).Path.TrimEnd('\', '/')
    foreach ($file in Get-ChildItem -LiteralPath $base -Recurse -File) {
        $relative = $file.FullName.Substring($base.Length + 1).Replace('\', '/')
        $isNotice = $file.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)([._ -].*)?$' -or
            $relative -match '(^|/)(licenses|licences)/[^/]+$'
        if ($isNotice -or ($Cargo -and $relative -match '^[^/]+/Cargo\.toml$')) {
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $file.FullName, "$Prefix/$relative", [IO.Compression.CompressionLevel]::Optimal)
        }
    }
}

try {
    Add-Notices (Join-Path $Dependencies 'cargo') 'rust-crates' -Cargo
    Add-Notices (Join-Path $Dependencies 'x64-windows/share') 'cpp-libraries'
    $sysroot = & rustc --print sysroot
    if ($LASTEXITCODE -ne 0) { throw 'Could not find Rust toolchain notices.' }
    $rustDocs = Join-Path $sysroot 'share/doc/rust'
    if (Test-Path -LiteralPath $rustDocs -PathType Container) {
        foreach ($name in 'COPYRIGHT-library.html', 'COPYRIGHT.html') {
            $file = Join-Path $rustDocs $name
            if (Test-Path -LiteralPath $file -PathType Leaf) {
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file, "rust-toolchain/$name")
            }
        }
        $licenses = Join-Path $rustDocs 'licenses'
        if (Test-Path -LiteralPath $licenses -PathType Container) {
            foreach ($file in Get-ChildItem -LiteralPath $licenses -File) {
                $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file.FullName, "rust-toolchain/licenses/$($file.Name)")
            }
        }
    }
} finally {
    $zip.Dispose()
    $stream.Dispose()
}
