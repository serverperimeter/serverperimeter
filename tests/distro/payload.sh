#!/bin/bash
# payload.sh <directory>: puts there what make-release.sh packs, from the working tree: the files in install.sh's CODE
# list, the built program and its version. Used by push.sh here and by tests/cloud/run.sh.
# SP_BINARY=FILE takes that build instead of rs/target/release/serverperimeter.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
DST=${1:?which directory?}
BIN=${SP_BINARY:-${CARGO_TARGET_DIR:-$ROOT/rs/target}/release/serverperimeter}
[ -x "$BIN" ] || { echo "$BIN is missing: cargo build --release --manifest-path rs/Cargo.toml" >&2; exit 1; }
[ -f "$ROOT/static/dist/bundle.wasm" ] || { echo "static/dist is not built: cd web && npm run build" >&2; exit 1; }
read -ra CODE < <(sed -n 's/^CODE=(\(.*\))$/\1/p' "$ROOT/install.sh")
[ ${#CODE[@]} -gt 5 ] || { echo "no CODE list in install.sh" >&2; exit 1; }
FILES=()
for f in "${CODE[@]}"; do
    case $f in
        serverperimeter | VERSION) ;;
        tools) FILES+=(tools/serverperimeter-mcp.py) ;;
        *) FILES+=("$f") ;;
    esac
done
rm -rf "$DST"
mkdir -p "$DST"
tar -C "$ROOT" --owner=0 --group=0 -cf - "${FILES[@]}" | tar -C "$DST" -xf -
install -m 755 "$BIN" "$DST/serverperimeter"
awk -F'"' '/^version/{print $2; exit}' "$ROOT/rs/Cargo.toml" >"$DST/VERSION"
