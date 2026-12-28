#!/bin/sh
# Build a macOS installer package (.pkg) for pyle, pyle-agent, and pyle-session.
# Ready for MDM distribution (Jamf, Kandji, Mosyle, Fleet, Intune).
#
# Usage:
#   sh scripts/build-macos-pkg.sh [--unsigned] <version> <bin-dir> <output-pkg>
#
# Signing & notarization environment variables (required unless --unsigned):
#   APPLE_DEVELOPER_ID_APP         e.g. "Developer ID Application: Acme Corp (TEAMID)"
#   APPLE_DEVELOPER_ID_INSTALLER   e.g. "Developer ID Installer: Acme Corp (TEAMID)"
#   APPLE_NOTARY_KEY_PATH          path to AuthKey_XXXX.p8 (App Store Connect API key)
#   APPLE_NOTARY_KEY_ID            key ID
#   APPLE_NOTARY_ISSUER_ID         issuer UUID
#   PYLE_SIGNING_KEY_URI          optional Ed25519 key URI to generate .sig files
#                                  for `trusted_signers` AFTER codesign
set -eu

UNSIGNED=0
if [ "${1:-}" = "--unsigned" ]; then
    UNSIGNED=1
    shift
fi

if [ "$#" -ne 3 ]; then
    echo "usage: $0 [--unsigned] <version> <bin-dir> <output-pkg>" >&2
    exit 2
fi

VERSION="$1"
BIN_DIR="$2"
OUT_PKG="$3"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENTITLEMENTS="$SCRIPT_DIR/macos-entitlements.plist"
IDENTIFIER="com.pyle.cli"

for bin in pyle pyle-agent pyle-session; do
    if [ ! -x "$BIN_DIR/$bin" ]; then
        echo "missing executable: $BIN_DIR/$bin" >&2
        exit 1
    fi
    if [ "$(lipo -archs "$BIN_DIR/$bin")" != "arm64" ]; then
        echo "expected an Apple Silicon executable: $BIN_DIR/$bin" >&2
        exit 1
    fi
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/root/usr/local/bin"
cp "$BIN_DIR/pyle" "$BIN_DIR/pyle-agent" "$BIN_DIR/pyle-session" "$STAGE/root/usr/local/bin/"
chmod 0755 "$STAGE/root/usr/local/bin/pyle" \
           "$STAGE/root/usr/local/bin/pyle-agent" \
           "$STAGE/root/usr/local/bin/pyle-session"

if [ "$UNSIGNED" -eq 0 ]; then
    : "${APPLE_DEVELOPER_ID_APP:?APPLE_DEVELOPER_ID_APP is required}"
    : "${APPLE_DEVELOPER_ID_INSTALLER:?APPLE_DEVELOPER_ID_INSTALLER is required}"
    for bin in pyle pyle-agent pyle-session; do
        codesign --force --options runtime --timestamp \
            --entitlements "$ENTITLEMENTS" \
            --sign "$APPLE_DEVELOPER_ID_APP" \
            "$STAGE/root/usr/local/bin/$bin"
        codesign --verify --strict --verbose=2 "$STAGE/root/usr/local/bin/$bin"
    done
fi

# Generate pyle .sig files AFTER codesign so hashes match the final signed Mach-O bytes.
if [ -n "${PYLE_SIGNING_KEY_URI:-}" ]; then
    sh "$SCRIPT_DIR/sign-executable.sh" application "$STAGE/root/usr/local/bin/pyle" "$PYLE_SIGNING_KEY_URI"
    sh "$SCRIPT_DIR/sign-executable.sh" agent "$STAGE/root/usr/local/bin/pyle-agent" "$PYLE_SIGNING_KEY_URI"
    sh "$SCRIPT_DIR/sign-executable.sh" session "$STAGE/root/usr/local/bin/pyle-session" "$PYLE_SIGNING_KEY_URI"
    chmod 0644 "$STAGE/root/usr/local/bin/"*.sig
fi

COMPONENT_PKG="$STAGE/pyle-component.pkg"
pkgbuild \
    --root "$STAGE/root" \
    --identifier "$IDENTIFIER" \
    --version "$VERSION" \
    --install-location "/" \
    "$COMPONENT_PKG"

mkdir -p "$(dirname "$OUT_PKG")"

# productbuild otherwise advertises both Intel and Apple Silicon hosts.
plutil -create xml1 "$STAGE/requirements.plist"
plutil -insert arch -json '["arm64"]' "$STAGE/requirements.plist"

if [ "$UNSIGNED" -eq 0 ]; then
    productbuild \
        --product "$STAGE/requirements.plist" \
        --package "$COMPONENT_PKG" \
        --sign "$APPLE_DEVELOPER_ID_INSTALLER" \
        "$OUT_PKG"

    pkgutil --check-signature "$OUT_PKG"

    if [ -n "${APPLE_NOTARY_KEY_PATH:-}" ] && [ -n "${APPLE_NOTARY_KEY_ID:-}" ] && [ -n "${APPLE_NOTARY_ISSUER_ID:-}" ]; then
        xcrun notarytool submit "$OUT_PKG" \
            --key "$APPLE_NOTARY_KEY_PATH" \
            --key-id "$APPLE_NOTARY_KEY_ID" \
            --issuer "$APPLE_NOTARY_ISSUER_ID" \
            --wait
        xcrun stapler staple "$OUT_PKG"
        xcrun stapler validate "$OUT_PKG"
        spctl -a -vv -t install "$OUT_PKG"
    else
        echo "error: APPLE_NOTARY_KEY_PATH, APPLE_NOTARY_KEY_ID, and APPLE_NOTARY_ISSUER_ID are required for signed release packages" >&2
        exit 1
    fi
else
    productbuild \
        --product "$STAGE/requirements.plist" \
        --package "$COMPONENT_PKG" \
        "$OUT_PKG"
fi

echo "built $OUT_PKG"
