#!/bin/bash
# enter.sh <name> [--net] -- command...
# Runs a command inside a running instance (run.sh --keep, stop.sh), or, if <name> is a distribution without a running
# instance, in a fresh copy of its root filesystem that is thrown away afterwards.
#   --net   private network: own loopback, 203.0.113.10 (server) and 198.51.100.7 (client), downloads through a proxy.
#           Without it a fresh copy shares the host's network; use that for package tests only, never to start services.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
usage() { die "usage: enter.sh <name> [--net] -- command..."; }
[ $# -ge 3 ] || usage
NAME=$1 NET=host
shift
if [ "$1" = --net ]; then NET=private; shift; fi
[ "$1" = -- ] && [ $# -ge 2 ] || usage
shift
check_name "$NAME"
if instance_pid "$NAME" >/dev/null; then instance_exec "$NAME" "$@"; exit; fi
known_distro "$NAME"
TMP=enter-$$
trap 'stop_instance "$TMP"' EXIT
trap 'exit 130' INT TERM
start_instance "$TMP" "$NAME" "$NET"
if [ "$NET" = private ]; then instance_exec "$TMP" bash /gw/guest/downloads.sh; fi
instance_exec "$TMP" "$@"
