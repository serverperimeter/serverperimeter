#!/bin/bash
# run.sh <name> [prepare|push|main|end|all]: one test server of do.py's MATRIX.
#   prepare   firewall on, web server with the three test sites (tests/distro/guest/provision.sh), release payload in /gw/payload
#   push      only the payload: what make-release.sh packs, with the program of SP_BINARY=FILE if that is set
#   main      install.sh --install-haproxy --open-firewall --front apply and the checks; the panel stays up
#   end       --front rollback and --uninstall
#   all       prepare and main (default)
# Results: tests/cloud/results/<name>/. Servers with cPanel are prepared by guest/cpanel-sites.sh instead.
# After `main`, panel.py <name> tries everything the panel does.
set -euo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$HERE/../..
STATE=${SP_CLOUD_STATE:-/root/.cache/gw-cloud}
NAME=${1:?which server?}; WHAT=${2:-all}
OUT=$HERE/results/$NAME
mkdir -p "$OUT"
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]][sys.argv[3]])' "$STATE/hosts.json" "$NAME" "$1"; }
WEB=$(field web) PANEL=$(field panel)
ssh_() { "$HERE/ssh.sh" "$NAME" "$@"; }

push() {
    local tmp
    tmp=$(mktemp -d)
    "$HERE/../distro/payload.sh" "$tmp/payload" || { rm -rf "$tmp"; exit 1; }
    tar -C "$tmp" --owner=0 --group=0 -czf - payload | ssh_ 'rm -rf /gw/payload && mkdir -p /gw && tar -C /gw -xzf -'
    rm -rf "$tmp"
    echo "   . payload: $(ssh_ 'find /gw/payload -type f | wc -l') files"
}

prepare() {
    echo "== $NAME: preparing ($WEB${PANEL:+, $PANEL})"
    { tar -C "$HERE" -czf - guest; } | ssh_ 'mkdir -p /gw && tar -C /gw -xzf -'
    "$HERE/ssh.sh" --put "$NAME" "$ROOT/tests/distro/guest/provision.sh" /gw/guest/provision.sh
    if [ "$PANEL" = cpanel ]; then
        ssh_ 'bash /gw/guest/cpanel-sites.sh'
    else
        ssh_ 'bash /gw/guest/firewall.sh' | sed 's/^/   . /'
        ssh_ "SP_REAL=1 bash /gw/guest/provision.sh $WEB own no"
    fi
    push
}

case $WHAT in
    prepare) prepare ;;
    push) push ;;
    main) python3 "$HERE/check.py" main "$NAME" "$OUT" ;;
    end) python3 "$HERE/check.py" end "$NAME" "$OUT" ;;
    all) prepare; python3 "$HERE/check.py" main "$NAME" "$OUT" ;;
    *) echo "prepare, push, main, end or all" >&2; exit 2 ;;
esac
