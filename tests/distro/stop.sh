#!/bin/bash
# stop.sh <instance>|--all: ends every process of a test instance and deletes its files. Safe to call again.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ $# = 1 ] || die "usage: stop.sh <instance>|--all"
if [ "$1" = --all ]; then
    for d in "$STATE"/run/*/; do [ ! -d "$d" ] || stop_instance "$(basename "$d")"; done
else
    stop_instance "$1"
fi
echo "stopped: $1"
