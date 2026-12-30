#!/bin/bash
# run.sh <distribution> --web apache|nginx|openlitespeed|none [options]: installs a server and ServerPerimeter in a test root
# and checks the result. Prints a table; the exit status is 1 if a check failed. See docs/testing.md.
#
#   --front apply       the web server owns 80/443; `install.sh --front apply` puts HAProxy in front, `rollback` undoes it.
#                       Without it HAProxy is already in front (web server on 127.0.0.1:9080/9443).
#   --install-haproxy   leave HAProxy out; install.sh gets the option --install-haproxy
#   --tz ZONE           time zone of the server (default UTC), for example Europe/Istanbul
#   --keep              leave the instance running (stop.sh NAME ends it); skips the rollback and uninstall checks
#   --bridge PORT       with --keep: the panel answers on https://127.0.0.1:PORT/ of this machine
#   --setup-only        prepare the server and the payload (/gw/payload), do not install; the web server owns 80/443
#   --as NAME           name of the instance (default: the distribution)
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
usage() { awk 'NR > 1 { if (!/^#/) exit; print substr($0, 3) }' "$0" >&2; die "$1"; }
DISTRO=${1:-}
[ -n "$DISTRO" ] || usage "which distribution? ($DISTROS)"
known_distro "$DISTRO"
shift
WEB='' FRONT=0 HAPROXY=yes TZONE='' KEEP=0 BRIDGE='' SETUP=0 NAME=$DISTRO
while [ $# -gt 0 ]; do
    case $1 in
        --web) WEB=${2:-}; shift ;;
        --front) [ "${2:-}" = apply ] || usage "--front apply is the only form"; FRONT=1; shift ;;
        --install-haproxy) HAPROXY=no ;;
        --tz) TZONE=${2:-}; shift ;;
        --keep) KEEP=1 ;;
        --bridge) BRIDGE=${2:-}; shift ;;
        --setup-only) SETUP=1 KEEP=1 ;;
        --as) NAME=${2:-}; shift ;;
        *) usage "unknown option: $1" ;;
    esac
    shift
done
case $WEB in apache|nginx|openlitespeed|none) ;; *) usage "--web apache, nginx, openlitespeed or none" ;; esac
[ -z "$TZONE" ] || [[ $TZONE =~ ^[A-Za-z_]+(/[A-Za-z_]+)*$ ]] || usage "bad time zone"
[ $FRONT = 0 ] || [ "$WEB" != none ] || usage "--front apply needs a web server"
if [ -n "$BRIDGE" ]; then
    [ $KEEP = 1 ] || usage "--bridge needs --keep"
    [[ $BRIDGE =~ ^[0-9]{4,5}$ ]] && [ "$BRIDGE" -le 65535 ] || usage "--bridge: a port from 1024"
    case $BRIDGE in 6969|6970) usage "port $BRIDGE belongs to the panel of this machine" ;; esac
    [ -z "$(ss -Hltn "sport = :$BRIDGE")" ] || die "port $BRIDGE is in use on this machine"
fi
check_name "$NAME"

ROLE=behind
if [ $FRONT = 1 ] || [ $SETUP = 1 ] || [ $HAPROXY = no ]; then ROLE=own; fi
COMBO=$DISTRO-$WEB
[ $FRONT = 0 ] || COMBO+=-front
[ $HAPROXY = yes ] || COMBO+=-install-haproxy
[ -z "$TZONE" ] || COMBO+=-tz
OUT=$STATE/results/$COMBO
rm -rf "$OUT"
mkdir -p "$OUT"

trap 'rc=$?; if [ $rc != 0 ] || [ $KEEP = 0 ]; then
    cp "$STATE/run/$NAME/shared/packages.log" "$OUT/" 2>/dev/null || true
    [ $KEEP = 1 ] && [ -e "$OUT/result.json" ] || stop_instance "$NAME"; fi' EXIT
trap 'exit 130' INT TERM

echo "== $COMBO: preparing the server"
start_instance "$NAME" "$DISTRO" private
# runs of the same distribution share one package cache, which apt and dnf cannot use at the same time
exec 9>"$STATE/cache/pkg/$DISTRO.lock"
flock 9
instance_exec "$NAME" /gw/guest/provision.sh "$WEB" "$ROLE" "$HAPROXY" "$TZONE" 9>&-
[ $HAPROXY = no ] || exec 9>&-                     # --install-haproxy uses the cache once more
"$HERE/push.sh" "$NAME"
if [ $SETUP = 1 ]; then
    echo "$NAME is ready: enter.sh $NAME -- bash -c '...'   (stop.sh $NAME ends it)"
    exit 0
fi

echo "== $COMBO: installing ServerPerimeter and checking"
rc=0
/usr/bin/env -i "${CLEAN_ENV[@]}" nsenter --target "$(instance_pid "$NAME")" --net -- \
    python3 "$HERE/check.py" "$NAME" "$COMBO" "$OUT" "$FRONT" "$HAPROXY" "$KEEP" || rc=$?
if [ $KEEP = 1 ]; then
    if [ -n "$BRIDGE" ]; then bridge "$NAME" "$BRIDGE" 6969; echo "Panel:  https://127.0.0.1:$BRIDGE/"; fi
    [ ! -s "$OUT/admin.txt" ] || echo "Login:  $(cat "$OUT/admin.txt")"
    echo "Instance $NAME keeps running; stop.sh $NAME ends it."
fi
exit $rc
