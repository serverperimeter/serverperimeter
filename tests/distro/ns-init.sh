#!/bin/bash
# First process of a test instance (started by lib.sh inside fresh namespaces): mounts the root and reaps children.
set -euo pipefail
DIR=$1 ROOT=$2 LOWER=$3 CACHE=$4 NET=$5 HOST_MNT=$6 HOST_NET=$7 HOST_INODE=$8

# never touch mounts or addresses of the host: refuse to run outside private namespaces
fail() { echo "$1" >&2; exit 1; }
[ $$ = 1 ] || fail "not the first process of a pid namespace"
[ "$(readlink /proc/self/ns/mnt)" != "$HOST_MNT" ] || fail "not in a private mount namespace"
[ "$NET" = host ] || [ "$(readlink /proc/self/ns/net)" != "$HOST_NET" ] || fail "not in a private network namespace"

mount --make-rprivate /                             # nothing below may propagate to the host
[ -f "$LOWER/.gw-test-root" ] || fail "$LOWER is not a test root"

mount -t overlay overlay -o "lowerdir=$LOWER,upperdir=$DIR/upper,workdir=$DIR/work" "$ROOT"
[ -f "$ROOT/.gw-test-root" ] && [ ! "$ROOT" -ef / ] || fail "the test root is not mounted"
mount -t proc proc "$ROOT/proc"
mount --bind "$ROOT/proc/sys" "$ROOT/proc/sys"
mount -o remount,ro,bind "$ROOT/proc/sys"            # kernel settings are shared with the host
mount --bind /dev/null "$ROOT/proc/sysrq-trigger"
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$ROOT/sys"
mount -t tmpfs -o mode=755,size=1m tmpfs "$ROOT/dev"
for d in null zero full random urandom tty; do
    : >"$ROOT/dev/$d"
    mount --bind "/dev/$d" "$ROOT/dev/$d"
done
mkdir "$ROOT/dev/pts" "$ROOT/dev/shm"
mount -t devpts -o newinstance,ptmxmode=0666,mode=620,gid=5 devpts "$ROOT/dev/pts"
ln -s pts/ptmx "$ROOT/dev/ptmx"
ln -s /proc/self/fd "$ROOT/dev/fd"
ln -s /proc/self/fd/0 "$ROOT/dev/stdin"
ln -s /proc/self/fd/1 "$ROOT/dev/stdout"
ln -s /proc/self/fd/2 "$ROOT/dev/stderr"
mount -t tmpfs -o mode=1777,size=256m tmpfs "$ROOT/dev/shm"
mount -t tmpfs -o mode=755,size=256m tmpfs "$ROOT/run"
mkdir -p "$ROOT/run/lock" "$ROOT/gw" "$ROOT/root/.cache/pip" "$ROOT/var/cache/apt/archives" "$ROOT/var/cache/dnf"
chmod 1777 "$ROOT/run/lock"

DISTRO=$(<"$DIR/distro")
mount --bind "$DIR/shared" "$ROOT/gw"
mount --bind "$CACHE/pip" "$ROOT/root/.cache/pip"
case $DISTRO in
    ubuntu-*|debian-*) mount --bind "$CACHE/pkg/$DISTRO" "$ROOT/var/cache/apt/archives" ;;
    *) mount --bind "$CACHE/pkg/$DISTRO" "$ROOT/var/cache/dnf" ;;
esac

hostname "gw-${DISTRO//./-}"
rm -f "$ROOT/etc/resolv.conf"
if [ "$NET" = host ]; then
    cat /etc/resolv.conf >"$ROOT/etc/resolv.conf"
else
    # A server with one address and nothing reachable outside. The clients' network is only a local route: connections
    # from 198.51.100.x work, but no such address is on an interface, or the panel would protect it as the server's own.
    ip link set lo up
    ip addr add 203.0.113.10/32 dev lo
    ip route add local 198.51.100.0/24 dev lo
    ip route add default dev lo src 203.0.113.10
    echo "nameserver 127.0.0.1" >"$ROOT/etc/resolv.conf"
fi
printf '127.0.0.1 localhost\n203.0.113.10 %s a.test b.test\n' "$(hostname)" >"$ROOT/etc/hosts"

# From here on in the test root: the first process stays there and reaps children. A guard as in guest/run comes first.
exec chroot "$ROOT" /bin/bash -c '
    [ -f /.gw-test-root ] && [ "$(stat -c %i /)" != "$1" ] || exit 97
    cd /
    unset LD_PRELOAD
    printf gw-init >/proc/$$/comm
    : >/gw/ready
    trap "exit 0" TERM
    while :; do sleep 3600 & wait $! || true; done' gw-init "$HOST_INODE"
