# Installs the `pyle` CLI from a GitHub release (Windows, x86_64).
#
#   irm https://github.com/Plawn/pgate/releases/latest/download/install.ps1 | iex
#
#   $env:PYLE_VERSION      a release tag (v0.1.0); default: the latest release
#   $env:PYLE_INSTALL_DIR  where the binary goes; default: %LOCALAPPDATA%\pyle\bin
#   $env:PYLE_REPO         owner/name of the repository; default: Plawn/pgate
$ErrorActionPreference = 'Stop'

$repo = if ($env:PYLE_REPO) { $env:PYLE_REPO } else { 'Plawn/pgate' }
$dir = if ($env:PYLE_INSTALL_DIR) { $env:PYLE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'pyle\bin' }
$base = "https://github.com/$repo/releases"

$version = $env:PYLE_VERSION
if (-not $version) {
    $release = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
    $version = $release.tag_name
    if (-not $version) { throw "cannot find the latest release of $repo; set PYLE_VERSION" }
}

$archive = "pyle-$version-x86_64-pc-windows-msvc.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("pyle-" + [Guid]::NewGuid())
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
    if (Test-Path (Join-Path $tmp 'pyle-session.exe')) {
        Move-Item (Join-Path $tmp 'pyle-session.exe') (Join-Path $dir 'pyle-session.exe') -Force
    }
    if (Test-Path (Join-Path $tmp 'pyle-agent.exe')) {
        Move-Item (Join-Path $tmp 'pyle-agent.exe') (Join-Path $dir 'pyle-agent.exe') -Force
    }
    Move-Item (Join-Path $tmp 'pyle.exe') (Join-Path $dir 'pyle.exe') -Force
}
finally {
    Remove-Item $tmp -Recurse -Force
}

Write-Host "Installed $(& (Join-Path $dir 'pyle.exe') --version) in $dir"
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable('Path', "$userPath;$dir", 'User')
    Write-Host "Added $dir to your PATH: open a new terminal."
}
