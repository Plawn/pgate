#!/bin/sh
# Installs the `pgate` CLI from a GitHub release (Linux, macOS).
#
#   curl -fsSL https://github.com/Plawn/pgate/releases/latest/download/install.sh | sh
#
#   PGATE_VERSION      a release tag (v0.1.0); default: the latest release
#   PGATE_INSTALL_DIR  where the binary goes; default: ~/.local/bin
#   PGATE_REPO         owner/name of the repository; default: Plawn/pgate
set -eu

repo="${PGATE_REPO:-Plawn/pgate}"
dir="${PGATE_INSTALL_DIR:-$HOME/.local/bin}"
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

version="${PGATE_VERSION:-}"
if [ -z "$version" ]; then
    # /releases/latest redirects to /releases/tag/<tag>.
    version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$base/latest" | sed 's|.*/tag/||')
    case "$version" in
        v*) ;;
        *) fail "cannot find the latest release of $repo; set PGATE_VERSION" ;;
    esac
fi

archive="pgate-$version-$arch-$os.tar.gz"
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
# Replaced in one step: a running pgate keeps the file it started from.
mv -f "$tmp/pgate" "$dir/pgate.new"
chmod 755 "$dir/pgate.new"
mv -f "$dir/pgate.new" "$dir/pgate"
if [ -f "$tmp/pgate-session" ]; then
    chmod 755 "$tmp/pgate-session"
    mv -f "$tmp/pgate-session" "$dir/pgate-session"
fi
if [ -f "$tmp/pgate-agent" ]; then
    chmod 755 "$tmp/pgate-agent"
    mv -f "$tmp/pgate-agent" "$dir/pgate-agent"
fi

echo "Installed $("$dir/pgate" --version) in $dir"
case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "Add it to your PATH:  export PATH=\"$dir:\$PATH\"" ;;
esac
