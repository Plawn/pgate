#!/bin/sh
# Run only in the trusted packaging environment, after any platform signing.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: $0 application|agent|session EXECUTABLE ED25519_PRIVATE_KEY_URI" >&2
    exit 2
fi
case "$1" in
    application|agent|session) ;;
    *) echo "Invalid signing role" >&2; exit 2 ;;
esac
test -f "$2"
work=$(mktemp -d)
trap 'rm -f "$work/message" "$work/signature" "$work/public.der"; rmdir "$work"' EXIT
printf 'pgate-v1:%s\n' "$1" >"$work/message"
openssl dgst -sha256 -binary <"$2" >>"$work/message"
openssl pkeyutl -sign -rawin -inkey "$3" -in "$work/message" -out "$work/signature"
openssl pkey -in "$3" -pubout -outform DER -out "$work/public.der"
test "$(wc -c <"$work/public.der")" -eq 44
test "$(wc -c <"$work/signature")" -eq 64
openssl pkeyutl -verify -rawin -pubin -inkey "$work/public.der" -keyform DER \
    -sigfile "$work/signature" -in "$work/message" >&2
chmod 644 "$work/signature"
mv -f "$work/signature" "$2.sig"
openssl base64 -A -in "$work/public.der"
printf '\n'
