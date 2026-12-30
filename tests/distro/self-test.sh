#!/bin/bash
# self-test.sh [distribution]: proves that commands run in the test root and leave nothing on the host.
# start_instance repeats the core of this (self_test in lib.sh) for every instance.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
D=${1:-ubuntu-24.04} I=selftest-$$
# what the guest scripts would touch if they ran on the host, and what the namespaces must keep private
files() {
    sha256sum /etc/hosts /etc/resolv.conf /etc/hostname /etc/pip.conf /etc/dnf/dnf.conf /etc/haproxy/haproxy.cfg /root/.curlrc 2>&1 || true
    ls -d /.probe /gw /.gw-test-root /etc/apt/apt.conf.d/99gw-harness /etc/gw-tls 2>/dev/null || true
    cat /proc/sys/vm/swappiness /proc/sys/kernel/hostname
    ip -o addr | awk '{print $2, $3, $4}'
    awk -v d="$STATE" 'index($0, d)' /proc/mounts
}
before=$(files)
[ ! -e /.probe ] || die "/.probe exists on the host"
trap 'stop_instance "$I"' EXIT
start_instance "$I" "$D" private
instance_exec "$I" touch /.probe
[ -e "$STATE/run/$I/upper/.probe" ] || die "/.probe is not in the test root"
[ ! -e /.probe ] || die "/.probe is on the host"
if instance_exec "$I" bash -c 'echo 1 >/proc/sys/vm/swappiness' 2>/dev/null; then die "kernel settings are writable"; fi
instance_exec "$I" bash -c '[ ! -e /home/haproxymanager ] && [ "$(cat /proc/1/comm)" = gw-init ]' || die "the host is visible inside"
if tr '\0' '\n' <"/proc/$(instance_pid "$I")/environ" | grep -vqE '^((PATH|HOME|TERM|LANG|PWD|SHLVL|OLDPWD|_|LD_PRELOAD)=|$)'; then die "the caller's environment leaked into the instance"; fi
if bash "$HERE/guest/downloads.sh" 2>/dev/null; then die "guest scripts run outside an instance"; fi
stop_instance "$I"
stop_instance "$I"
after=$(files)
[ "$after" = "$before" ] || { diff <(echo "$before") <(echo "$after") >&2 || true; die "the host changed, see above"; }
echo "self-test passed ($D)"
