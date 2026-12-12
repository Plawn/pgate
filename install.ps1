# Installs the `pgate` CLI from a GitHub release (Windows, x86_64).
#
#   irm https://github.com/Plawn/pgate/releases/latest/download/install.ps1 | iex
#
#   $env:PGATE_VERSION      a release tag (v0.1.0); default: the latest release
#   $env:PGATE_INSTALL_DIR  where the binary goes; default: %LOCALAPPDATA%\pgate\bin
#   $env:PGATE_REPO         owner/name of the repository; default: Plawn/pgate
$ErrorActionPreference = 'Stop'

$repo = if ($env:PGATE_REPO) { $env:PGATE_REPO } else { 'Plawn/pgate' }
$dir = if ($env:PGATE_INSTALL_DIR) { $env:PGATE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'pgate\bin' }
$base = "https://github.com/$repo/releases"

$version = $env:PGATE_VERSION
if (-not $version) {
    $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
    $version = $release.tag_name
    if (-not $version) { throw "cannot find the latest release of $repo; set PGATE_VERSION" }
}

$archive = "pgate-$version-x86_64-pc-windows-msvc.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pgate-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Write-Host "Downloading $archive"
    Invoke-WebRequest "$base/download/$version/$archive" -OutFile (Join-Path $tmp $archive) -UseBasicParsing
    Invoke-WebRequest "$base/download/$version/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS') -UseBasicParsing

    $line = Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { ($_ -split '\s+')[1] -eq $archive }
    if (-not $line) { throw "$archive is not listed in SHA256SUMS" }
    $expected = ($line -split '\s+')[0]
    $actual = (Get-FileHash (Join-Path $tmp $archive) -Algorithm SHA256).Hash.ToLower()
    if ($expected -ne $actual) { throw "checksum mismatch for $archive (expected $expected, got $actual)" }

    Expand-Archive (Join-Path $tmp $archive) -DestinationPath $tmp
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    if (Test-Path (Join-Path $tmp 'pgate-session.exe')) {
        Move-Item (Join-Path $tmp 'pgate-session.exe') (Join-Path $dir 'pgate-session.exe') -Force
    }
    if (Test-Path (Join-Path $tmp 'pgate-agent.exe')) {
        Move-Item (Join-Path $tmp 'pgate-agent.exe') (Join-Path $dir 'pgate-agent.exe') -Force
    }
    Move-Item (Join-Path $tmp 'pgate.exe') (Join-Path $dir 'pgate.exe') -Force
}
finally {
    Remove-Item $tmp -Recurse -Force
}

Write-Host "Installed $(& (Join-Path $dir 'pgate.exe') --version) in $dir"
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$dir", 'User')
    Write-Host "Added $dir to your PATH: open a new terminal."
}
