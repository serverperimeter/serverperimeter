#!/bin/bash
# ssh.sh <name> [command...]: a root shell or one command on a test server of hosts.json (see do.py).
# scp:  ssh.sh --put <name> <local path> <remote path>
set -euo pipefail
STATE=${SP_CLOUD_STATE:-/root/.cache/gw-cloud}
OPTS=(-i "$STATE/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$STATE/known_hosts"
      -o ConnectTimeout=15 -o ServerAliveInterval=20 -o ServerAliveCountMax=6 -o LogLevel=ERROR)
addr() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["ip"])' "$STATE/hosts.json" "$1"; }
if [ "${1:-}" = --put ]; then
    exec scp -q -r "${OPTS[@]}" "$3" "root@$(addr "$2"):$4"
fi
[ $# -ge 1 ] || { echo "usage: ssh.sh <name> [command...]" >&2; exit 2; }
NAME=$1; shift
exec ssh "${OPTS[@]}" "root@$(addr "$NAME")" "$@"
