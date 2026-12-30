#!/bin/bash
# push.sh <instance>: puts the current release payload (payload.sh) into a running instance as /gw/payload.
# SP_BINARY=FILE takes that build of the program; SP_PAYLOAD=DIR a prepared payload, such as an unpacked release.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ $# = 1 ] || die "usage: push.sh <instance>"
instance_pid "$1" >/dev/null || die "instance $1 is not running"
DST=$STATE/run/$1/shared/payload
if [ -n "${SP_PAYLOAD:-}" ]; then
    [ -x "$SP_PAYLOAD/serverperimeter" ] || die "$SP_PAYLOAD has no program"
    rm -rf "$DST"
    mkdir -p "$DST"
    tar -C "$SP_PAYLOAD" --owner=0 --group=0 -cf - . | tar -C "$DST" -xf -
else
    "$HERE/payload.sh" "$DST"
fi
echo "/gw/payload: $(find "$DST" -type f | wc -l) files, program $(sha256sum "$DST/serverperimeter" | cut -c1-12)"
