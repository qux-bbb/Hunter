param(
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not $NoBuild) {
        cargo build --release -p hunter-cli -p hunter-desktop
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    }

    $manifest = [IO.File]::ReadAllText((Join-Path $root 'Cargo.toml'), [Text.Encoding]::UTF8)
    $match = [regex]::Match($manifest, '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"')
    if (-not $match.Success) { throw 'Cannot read workspace.package.version from Cargo.toml' }
    $version = $match.Groups[1].Value
    $name = "Hunter-$version-windows-x64"
    $stage = Join-Path $root "target\package\$name"
    $dist = Join-Path $root 'dist'
    $archive = Join-Path $dist "$name.zip"
    $checksum = Join-Path $dist "$name.zip.sha256"
    $cli = Join-Path $root 'target\release\hunter-cli.exe'
    $desktop = Join-Path $root 'target\release\hunter.exe'

    foreach ($binary in @($cli, $desktop)) {
        if (-not (Test-Path -LiteralPath $binary)) { throw "Missing release binary: $binary" }
    }
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
    New-Item -ItemType Directory -Force -Path $stage, $dist | Out-Null

    Copy-Item -LiteralPath $cli -Destination (Join-Path $stage 'hunter-cli.exe')
    Copy-Item -LiteralPath $desktop -Destination (Join-Path $stage 'hunter.exe')
    foreach ($file in @('README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md')) {
        Copy-Item -LiteralPath (Join-Path $root $file) -Destination (Join-Path $stage $file)
    }
    Copy-Item -LiteralPath (Join-Path $root 'docs') -Destination (Join-Path $stage 'docs') -Recurse
    # Application icons are compiled into the executables. Only the PNG shown
    # by README.md is useful to the unpacked user-facing package.
    $assets = Join-Path $stage 'assets'
    New-Item -ItemType Directory -Force -Path $assets | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'assets\hunter-256.png') -Destination (Join-Path $assets 'hunter-256.png')

    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -CompressionLevel Optimal
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($checksum, "$hash *$name.zip`n", [Text.Encoding]::ASCII)

    $size = [math]::Round((Get-Item -LiteralPath $archive).Length / 1MB, 2)
    Write-Output "Created $archive ($size MiB)"
    Write-Output "SHA256 $hash"
} finally {
    Pop-Location
}
