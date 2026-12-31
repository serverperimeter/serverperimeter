#!/bin/bash
# Packs the OPNsense package: release/os-serverperimeter-<version>.pkg.
#   opnsense/make-package.sh PROGRAM SSH-TARGET [ssh option ...]
# PROGRAM: the panel built for x86_64-unknown-freebsd. SSH-TARGET: an OPNsense machine of the release the package is
# for; `pkg create` runs there in a temporary folder and nothing is installed.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ $# -ge 2 ] || { sed -n '2,5p' opnsense/make-package.sh >&2; exit 2; }
PROGRAM=$1
shift
[ -f static/dist/bundle.wasm ] || { echo "static/dist is missing" >&2; exit 1; }
VERSION=$(awk -F'"' '/^version/{print $2; exit}' rs/Cargo.toml)
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
TOP=$STAGE/root/usr/local
APP=$TOP/serverperimeter
mkdir -p "$APP/deploy"
cp -R opnsense/root/. "$TOP/"
install -m 755 "$PROGRAM" "$APP/serverperimeter"
cp -R locales static templates LICENSE THIRD-PARTY.md THIRD-PARTY-NOTICES.txt uacatalog.json dc_asns.txt botfeeds.json googleips.json "$APP/"
cp -R deploy/haproxy "$APP/deploy/"
rm -rf "$APP/deploy/haproxy/__pycache__"
printf '%s\n' "$VERSION" > "$APP/VERSION"
cp opnsense/pkg/* "$STAGE/"
sed -i "s/@VERSION@/$VERSION/" "$STAGE/+MANIFEST"
(cd "$STAGE/root" && find . -type f | sed 's|^\.||' | sort) > "$STAGE/plist"
cat > "$STAGE/pack.sh" <<'EOF'
set -e
cd "$(dirname "$0")"
trap 'rm -rf "$PWD"' EXIT
find root -exec touch -h -t 202601010000 {} +
pkg create -q -M +MANIFEST -m . -p plist -r root -o out
cat out/*.pkg
EOF
mkdir -p release
D=/tmp/sp-pkg-$$
# understood by sh and by csh, root's shell on OPNsense
tar --owner=0 --group=0 -C "$STAGE" -czf - . | ssh "$@" "mkdir $D && tar -C $D -xzf - && /bin/sh $D/pack.sh" > "release/os-serverperimeter-$VERSION.pkg"
(cd release && sha256sum "os-serverperimeter-$VERSION.pkg" > "os-serverperimeter-$VERSION.pkg.sha256")
ls -l "release/os-serverperimeter-$VERSION.pkg"
