#!/bin/sh
# Compare the locked Git dependencies with a developer's db-kit checkout.
set -eu
cd "$(dirname "$0")/.."
root="${1:-../db-kit}"
revision=$(git -C "$root" rev-parse --verify HEAD)
source="git+https://github.com/Plawn/db-kit.git?rev=$revision#$revision"
for package in db-core db-protocol db-catalog; do
    if ! awk -v package="$package" -v source="$source" '
        /^name = / { selected = ($3 == "\"" package "\"") }
        selected && /^source = / && $3 == "\"" source "\"" { found = 1 }
        END { exit !found }
    ' Cargo.lock; then
        echo "$package is not locked to db-kit $revision" >&2
        exit 1
    fi
done
