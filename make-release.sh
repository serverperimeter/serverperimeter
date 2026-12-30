#!/bin/bash
# Builds the program and the web interface and packs release/serverperimeter-<version>.tar.gz (+ .sha256).
#   make-release.sh [--skip-build]     --skip-build: use the program and static/dist as they are
# With the closed repository checked out at pro/ the paid modules are built in, else this is the open edition; the web
# build looks for it the same way.
# Build it on a system with glibc 2.28 (EL 8): the program then runs on every supported system.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BIN=${CARGO_TARGET_DIR:-rs/target}/release/serverperimeter

FEATURES=()
if [ -f pro/rs/mod.rs ]; then
    FEATURES=(--features pro)
    EDITION="full edition: with the paid modules from pro/"
else
    EDITION="open edition: no pro/ here"
fi

case "${1:-}" in
    "") echo "Building the $EDITION"
        cargo build --release --manifest-path rs/Cargo.toml ${FEATURES[@]+"${FEATURES[@]}"}
        (cd web && npm ci && npm run i18n && npm run build) ;;
    --skip-build) ;;
    *) echo "usage: make-release.sh [--skip-build]" >&2; exit 2 ;;
esac
[ -f static/dist/bundle.wasm ] || { echo "static/dist is missing" >&2; exit 1; }
[ -x "$BIN" ] || { echo "$BIN is missing" >&2; exit 1; }

VERSION=$(awk -F'"' '/^version/{print $2; exit}' rs/Cargo.toml)
NAME=serverperimeter-$VERSION
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
install -m 755 "$BIN" "$STAGE/serverperimeter"
printf '%s\n' "$VERSION" > "$STAGE/VERSION"
mkdir -p release
tar --owner=0 --group=0 --transform "s|^|$NAME/|" -czf "release/$NAME.tar.gz" \
    locales static templates deploy docs tools/serverperimeter-mcp.py install.sh README.md LICENSE THIRD-PARTY.md THIRD-PARTY-NOTICES.txt uacatalog.json dc_asns.txt botfeeds.json googleips.json \
    -C "$STAGE" serverperimeter VERSION
(cd release && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "release/$NAME.tar.gz"
