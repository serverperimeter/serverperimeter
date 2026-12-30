# Shared by the scripts in this directory (sourced, not run). See docs/testing.md.
#
# A test instance is a set of private namespaces (mount, pid, uts, ipc and, for tests, net) whose root is an overlay on
# an unpacked distribution. The host sees only processes: every mount lives in the instance's own mount namespace and
# disappears with its first process.

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STATE=${SP_DISTRO_STATE:-/opt/gw-distro-test}
DISTROS="ubuntu-22.04 ubuntu-24.04 debian-12 almalinux-9 almalinux-8 centos-stream-9"
SERVER_IP=203.0.113.10          # documentation addresses (RFC 5737); they exist only inside the private network namespace
CLIENT_IP=198.51.100.7
# nothing of the caller's environment (which may hold secrets) reaches an instance
CLEAN_ENV=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TERM=dumb LANG=C.UTF-8)

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
[[ $STATE =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ && $STATE != *..* ]] || die "bad SP_DISTRO_STATE: $STATE"

known_distro() { [[ " $DISTROS " == *" $1 "* ]] || die "unknown distribution: $1 (known: $DISTROS)"; }
check_name() { [[ $1 =~ ^[a-z0-9][a-z0-9._-]{0,40}$ ]] || die "bad instance name: $1"; }

# pid of the first process of an instance, as the host sees it; fails if the instance is not running
instance_pid() {
    local outer kids
    outer=$(cat "$STATE/run/$1/outer.pid" 2>/dev/null) || return 1
    [ "$( (tr '\0' ' ' <"/proc/$outer/cmdline") 2>/dev/null | awk -v i="$STATE/run/$1" 'index($0, i " "){print "ours"}')" = ours ] || return 1
    kids=$(cat "/proc/$outer/task/$outer/children" 2>/dev/null) || return 1
    [ -n "$kids" ] || return 1
    printf '%s\n' "${kids%% *}"
}

# Fails unless $1 is a directory below <state>/rootfs that rootfs.sh unpacked, or an instance's mount point there.
check_root() {
    local real
    real=$(realpath -e -- "$1") || die "no such root: $1"
    [[ $real == "$(realpath -e -- "$STATE/rootfs")"/?* ]] || die "$real is not below $STATE/rootfs; nothing was run"
    [ ! "$real" -ef / ] || die "$real is the host's root; nothing was run"
}

# Run a command inside a running instance. Commands reach the instance only as arguments of /gw/run, a file that exists
# only there; it checks the marker of the test root and the root inode before it executes them. The bounding set keeps
# root in the instance away from the host's kernel. The real stderr travels as fd 3: /gw/run restores it, so that loader
# messages about a preload of the host do not mix with the command's output.
instance_exec() {
    local pid inst=$1 root=$STATE/rootfs/.live/$1
    shift
    pid=$(instance_pid "$inst") || die "instance $inst is not running"
    check_root "$root"
    [ -f "/proc/$pid/root/.gw-test-root" ] || die "instance $inst has the wrong root directory; nothing was run"
    /usr/bin/env -i "${CLEAN_ENV[@]}" \
        setpriv --bounding-set=-sys_module,-sys_time,-sys_boot,-sys_rawio \
        nsenter --target "$pid" --mount --uts --ipc --net --pid --wd=/ -- \
        chroot "$root" /gw/run "$(stat -c %i /)" "$@" 3>&2 2>/dev/null
}

# start_instance <instance> <distro> <private|host>
start_instance() {
    local inst=$1 distro=$2 net=$3 dir=$STATE/run/$1 root=$STATE/rootfs/.live/$1 flag=() n
    check_name "$inst"
    known_distro "$distro"
    if instance_pid "$inst" >/dev/null; then die "instance $inst is already running (stop.sh $inst)"; fi
    "$HERE/rootfs.sh" "$distro" >/dev/null
    stop_instance "$inst"
    mkdir -p "$dir"/{upper,work,shared} "$root" "$STATE/cache/pkg/$distro/partial" "$STATE/cache/pip"
    check_root "$root"
    check_root "$STATE/rootfs/$distro"
    [ -f "$STATE/rootfs/$distro/.gw-test-root" ] || die "$STATE/rootfs/$distro was not unpacked by rootfs.sh"
    cp -a "$HERE/guest" "$dir/shared/guest"
    install -m 755 "$HERE/guest/run" "$dir/shared/run"
    printf '%s\n' "$distro" >"$dir/distro"
    [ "$net" = host ] || flag=(--net)
    # shellcheck disable=SC2016
    /usr/bin/env -i "${CLEAN_ENV[@]}" /bin/bash -c 'echo $$ >"$1/outer.pid"; exec setsid unshare --mount --pid --uts --ipc "${@:2}"' _ \
        "$dir" ${flag[@]+"${flag[@]}"} --fork --kill-child --propagation private -- /bin/bash "$HERE/ns-init.sh" "$dir" "$root" \
        "$STATE/rootfs/$distro" "$STATE/cache" "$net" \
        "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/net)" "$(stat -c %i /)" \
        </dev/null >"$dir/init.log" 2>&1 &
    disown
    for n in $(seq 100); do
        [ -e "$dir/shared/ready" ] && break
        [ "$n" -lt 100 ] || { cat "$dir/init.log" >&2; stop_instance "$inst"; die "instance $inst did not start"; }
        sleep 0.1
    done
    self_test "$inst"
    [ "$net" = host ] || start_proxy "$inst"
}

# Before anything else runs in an instance: a file written to its / must appear in its overlay and not on the host.
self_test() {
    local dir=$STATE/run/$1 name=.gw-probe-$$-$RANDOM ok=1
    [ ! -e "/$name" ] || die "self-test: /$name exists on the host"
    instance_exec "$1" touch "/$name" || ok=0
    [ -e "$dir/upper/$name" ] && [ ! -e "/$name" ] || ok=0
    instance_exec "$1" rm -f "/$name" || ok=0
    [ $ok = 1 ] || { stop_instance "$1"; die "self-test: commands do not run in the test root; instance stopped"; }
}

# helper <instance> <name> cmd...: a host-side process that belongs to an instance; stop_instance ends it
helper() {
    local dir=$STATE/run/$1 name=$2
    shift 2
    # shellcheck disable=SC2016
    bash -c 'echo $$ >"$1"; exec setsid "${@:2}"' _ "$dir/$name.helper" "$@" </dev/null >>"$dir/$name.log" 2>&1 &
    disown
}

# The private network has no route out. Package managers and curl inside it are configured to use 127.0.0.1:3128,
# which ends in proxy.py on the host through a unix socket. No port is opened on the host.
start_proxy() {
    local inst=$1 sock=$STATE/run/$1/proxy.sock pid n
    pid=$(instance_pid "$inst")
    helper "$inst" proxy python3 "$HERE/proxy.py" "$sock"
    for n in $(seq 50); do [ -S "$sock" ] && break; sleep 0.1; done
    [ -S "$sock" ] || die "the download proxy did not start: $STATE/run/$inst/proxy.log"
    helper "$inst" proxy-in nsenter --target "$pid" --net socat TCP-LISTEN:3128,bind=127.0.0.1,fork,reuseaddr "UNIX-CONNECT:$sock"
}

# bridge <instance> <host port> <port inside>: 127.0.0.1:<host port> on the host -> 127.0.0.1:<port> in the instance
bridge() {
    local inst=$1 sock=$STATE/run/$1/bridge.sock pid
    pid=$(instance_pid "$inst")
    helper "$inst" bridge-in nsenter --target "$pid" --net socat "UNIX-LISTEN:$sock,fork,mode=600" "TCP:127.0.0.1:$3"
    helper "$inst" bridge-out socat "TCP-LISTEN:$2,bind=127.0.0.1,fork,reuseaddr" "UNIX-CONNECT:$sock"
}

stop_instance() {
    local inst=$1 dir=$STATE/run/$1 f p n
    check_name "$inst"
    [ -d "$dir" ] || [ -d "$STATE/rootfs/.live/$inst" ] || return 0
    for f in "$dir"/*.helper; do
        [ -e "$f" ] || continue
        p=$(cat "$f")
        # only if the pid still belongs to this instance's helper
        if (tr '\0' ' ' <"/proc/$p/cmdline") 2>/dev/null | grep -qE "socat|proxy\.py"; then kill -- "-$p" 2>/dev/null || true; fi
    done
    if p=$(instance_pid "$inst"); then
        kill -KILL "$p"                       # first process of the pid namespace: the kernel ends all others
        for n in $(seq 100); do
            [ -e "/proc/$p" ] || [ -e "/proc/$(cat "$dir/outer.pid")" ] || break
            sleep 0.1
        done
        [ ! -e "/proc/$p" ] || die "instance $inst did not stop (pid $p)"
    fi
    if awk -v d="$dir/" -v r="$STATE/rootfs/.live/$inst" 'index($2, d) == 1 || $2 == r{f = 1} END{exit !f}' /proc/mounts; then die "mounts left for $inst"; fi
    rm -rf "$dir"
    [ ! -d "$STATE/rootfs/.live/$inst" ] || rmdir "$STATE/rootfs/.live/$inst" 2>/dev/null || true      # an empty mount point; rmdir on purpose
}
