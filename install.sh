#!/bin/sh
# Installs the `pyle` CLI from a GitHub release (Linux, Apple Silicon Macs).
#
#   curl -fsSL https://github.com/Plawn/pgate/releases/latest/download/install.sh | sh
#
#   PYLE_VERSION      a release tag (v0.1.0); default: the latest release
#   PYLE_INSTALL_DIR  where the binary goes; default: ~/.local/bin
#   PYLE_REPO         owner/name of the repository; default: Plawn/pgate
set -eu

repo="${PYLE_REPO:-Plawn/pgate}"
dir="${PYLE_INSTALL_DIR:-$HOME/.local/bin}"
base="https://github.com/$repo/releases"

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

case "$(uname -s)" in
    Linux) os=unknown-linux-musl ;;
    Darwin) os=apple-darwin ;;
    *) fail "unsupported system $(uname -s); on Windows use install.ps1" ;;
esac
case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=aarch64 ;;
    *) fail "unsupported architecture $(uname -m)" ;;
esac

# Rosetta reports x86_64 even on Apple Silicon.
if [ "$os" = apple-darwin ] && [ "$arch" = x86_64 ]; then
    if [ "$(sysctl -in sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
        arch=aarch64
    else
        fail "pyle requires Apple Silicon on macOS. Intel Macs are unsupported."
    fi
fi

version="${PYLE_VERSION:-}"
if [ -z "$version" ]; then
    # /releases/latest redirects to /releases/tag/<tag>.
    version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$base/latest" | sed 's|.*/tag/||')
    case "$version" in
        v*) ;;
        *) fail "cannot find the latest release of $repo; set PYLE_VERSION" ;;
    esac
fi

archive="pyle-$version-$arch-$os.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "Downloading $archive"
curl -fsSL -o "$tmp/$archive" "$base/download/$version/$archive" \
    || fail "no $archive in release $version"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/download/$version/SHA256SUMS" \
    || fail "release $version has no SHA256SUMS"

expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$tmp/SHA256SUMS")
[ -n "$expected" ] || fail "$archive is not listed in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$tmp/$archive" | awk '{ print $1 }')
else
    actual=$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive (expected $expected, got $actual)"

tar -xzf "$tmp/$archive" -C "$tmp"
mkdir -p "$dir"
# Replaced in one step: a running pyle keeps the file it started from.
mv -f "$tmp/pyle" "$dir/pyle.new"
chmod 755 "$dir/pyle.new"
mv -f "$dir/pyle.new" "$dir/pyle"
if [ -f "$tmp/pyle-session" ]; then
    chmod 755 "$tmp/pyle-session"
    mv -f "$tmp/pyle-session" "$dir/pyle-session"
fi
if [ -f "$tmp/pyle-agent" ]; then
    chmod 755 "$tmp/pyle-agent"
    mv -f "$tmp/pyle-agent" "$dir/pyle-agent"
fi

echo "Installed $("$dir/pyle" --version) in $dir"
case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;;
esac
