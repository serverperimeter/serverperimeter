#!/bin/bash
# matrix.sh [-j N] [combination...]: runs several combinations and prints one table (Markdown).
# A combination is a line of run.sh arguments. Without arguments: the full list below.
# Every combination runs; the exit status is 1 if one failed.
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
JOBS=3
if [ "${1:-}" = -j ]; then JOBS=$2; shift 2; fi
[[ $JOBS =~ ^[1-9]$ ]] || die "-j: 1 to 9"
ALL=(
    "ubuntu-22.04 --web none"
    "ubuntu-24.04 --web none"
    "debian-12 --web none"
    "almalinux-8 --web none"
    "almalinux-9 --web none"
    "centos-stream-9 --web none"
    "almalinux-9 --web none --tz Europe/Istanbul"
    "ubuntu-24.04 --web apache"
    "ubuntu-24.04 --web nginx"
    "almalinux-9 --web apache"
    "almalinux-9 --web nginx"
    "ubuntu-24.04 --web openlitespeed"
    "almalinux-9 --web openlitespeed"
    "ubuntu-24.04 --web apache --front apply"
    "ubuntu-24.04 --web nginx --front apply"
    "ubuntu-24.04 --web openlitespeed --front apply"
    "ubuntu-22.04 --web apache --front apply"
    "ubuntu-22.04 --web nginx --front apply"
    "ubuntu-22.04 --web openlitespeed --front apply"
    "debian-12 --web apache --front apply"
    "debian-12 --web nginx --front apply --install-haproxy"
    "almalinux-8 --web apache --front apply"
    "almalinux-8 --web nginx --front apply"
    "almalinux-9 --web apache --front apply --install-haproxy"
    "almalinux-9 --web nginx --front apply"
    "almalinux-9 --web openlitespeed --front apply"
    "centos-stream-9 --web apache --front apply"
    "centos-stream-9 --web nginx --front apply"
    "debian-12 --web openlitespeed --front apply"
    "almalinux-8 --web openlitespeed --front apply"
    "ubuntu-24.04 --web none --install-haproxy"
    "almalinux-9 --web none --install-haproxy"
)
[ $# = 0 ] || ALL=("$@")

# one snapshot for all runs, so that a file edited meanwhile does not split the matrix
SNAP=$STATE/payload-$$
trap 'rm -rf "$SNAP"' EXIT
mkdir -p "$SNAP" "$STATE/results"
if [ -z "${SP_PAYLOAD:-}" ]; then
    "$HERE/payload.sh" "$SNAP" || die "no payload"
    export SP_PAYLOAD=$SNAP
fi
for d in $(printf '%s\n' "${ALL[@]}" | awk '{print $1}' | sort -u); do "$HERE/rootfs.sh" "$d" >/dev/null || die "no root filesystem for $d"; done

files=() rc=0 i=0
for c in "${ALL[@]}"; do
    i=$((i + 1))
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n || rc=1; done
    # shellcheck disable=SC2086
    "$HERE/run.sh" $c --as "matrix-$i" >"$STATE/results/run-$i.log" 2>&1 &
    name=$(awk '{ n = $1 "-" $3; if (/--front/) n = n "-front"; if (/--install-haproxy/) n = n "-install-haproxy"; if (/--tz/) n = n "-tz"; print n }' <<<"$c")
    files+=("$STATE/results/$name/result.json")
    echo "started: $c   ($STATE/results/run-$i.log)" >&2
done
while [ -n "$(jobs -rp)" ]; do wait -n || rc=1; done
have=()
for f in "${files[@]}"; do if [ -e "$f" ]; then have+=("$f"); else echo "no result: $f" >&2; rc=1; fi; done
[ ${#have[@]} = 0 ] || python3 "$HERE/check.py" --table "${have[@]}"
exit $rc
