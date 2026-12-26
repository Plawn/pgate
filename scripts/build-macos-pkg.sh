#!/bin/sh
# Build a macOS installer package (.pkg) for pgate, pgate-agent, and pgate-session.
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
#   PGATE_SIGNING_KEY_URI          optional Ed25519 key URI to generate .sig files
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
IDENTIFIER="com.pgate.cli"

for bin in pgate pgate-agent pgate-session; do
    if [ ! -x "$BIN_DIR/$bin" ]; then
        echo "missing executable: $BIN_DIR/$bin" >&2
        exit 1
    fi
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/root/usr/local/bin"
cp "$BIN_DIR/pgate" "$BIN_DIR/pgate-agent" "$BIN_DIR/pgate-session" "$STAGE/root/usr/local/bin/"
chmod 0755 "$STAGE/root/usr/local/bin/pgate" \
           "$STAGE/root/usr/local/bin/pgate-agent" \
           "$STAGE/root/usr/local/bin/pgate-session"

if [ "$UNSIGNED" -eq 0 ]; then
    : "${APPLE_DEVELOPER_ID_APP:?APPLE_DEVELOPER_ID_APP is required}"
    : "${APPLE_DEVELOPER_ID_INSTALLER:?APPLE_DEVELOPER_ID_INSTALLER is required}"
    for bin in pgate pgate-agent pgate-session; do
        codesign --force --options runtime --timestamp \
            --entitlements "$ENTITLEMENTS" \
            --sign "$APPLE_DEVELOPER_ID_APP" \
            "$STAGE/root/usr/local/bin/$bin"
        codesign --verify --strict --verbose=2 "$STAGE/root/usr/local/bin/$bin"
    done
fi

# Generate pgate .sig files AFTER codesign so hashes match the final signed Mach-O bytes.
if [ -n "${PGATE_SIGNING_KEY_URI:-}" ]; then
    sh "$SCRIPT_DIR/sign-executable.sh" application "$STAGE/root/usr/local/bin/pgate" "$PGATE_SIGNING_KEY_URI"
    sh "$SCRIPT_DIR/sign-executable.sh" agent "$STAGE/root/usr/local/bin/pgate-agent" "$PGATE_SIGNING_KEY_URI"
    sh "$SCRIPT_DIR/sign-executable.sh" session "$STAGE/root/usr/local/bin/pgate-session" "$PGATE_SIGNING_KEY_URI"
    chmod 0644 "$STAGE/root/usr/local/bin/"*.sig
fi

COMPONENT_PKG="$STAGE/pgate-component.pkg"
pkgbuild \
    --root "$STAGE/root" \
    --identifier "$IDENTIFIER" \
    --version "$VERSION" \
    --install-location "/" \
    "$COMPONENT_PKG"

mkdir -p "$(dirname "$OUT_PKG")"

if [ "$UNSIGNED" -eq 0 ]; then
    productbuild \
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
        --package "$COMPONENT_PKG" \
        "$OUT_PKG"
fi

echo "built $OUT_PKG"
