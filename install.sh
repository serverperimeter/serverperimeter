#!/bin/bash
# ServerPerimeter installer. See docs/install.md.
set -euo pipefail

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DIR=/opt/serverperimeter
PORT=
ADMIN=admin
FRONTENDS=()
MODE=install SNIPPET=1 APPLY=0 DRY=0 FORCE=0 PURGE=0 GET_HAPROXY=0 FRONT='' STAMP='' OPEN_FW=0

CODE=(serverperimeter VERSION locales static templates deploy docs tools install.sh README.md LICENSE THIRD-PARTY.md THIRD-PARTY-NOTICES.txt uacatalog.json dc_asns.txt botfeeds.json googleips.json)
# the files of version 1.0 and older, which an upgrade and an uninstall take away
OLD_CODE=(app.py hpm requirements.txt venv __pycache__)
TESTED_HAPROXY="1.8 2.4 2.6 2.8 3.0 3.2"

usage() {
    cat <<'EOF'
Usage: install.sh [options]

  --dir DIR              program directory (default /opt/serverperimeter)
  --port N               panel port, HTTPS (default 6969)
  --user-name NAME       name of the first admin (default admin)
  --install-haproxy      install HAProxy (and rsyslog) from the distribution's packages if it is missing
  --front plan           a web server holds ports 80 and 443: print what it takes to put HAProxy in front, change nothing
  --front apply          do it: with backups, a test of every site and an automatic way back
  --front rollback [T]   undo the last switch, or the one of time T (YYYYMMDD-HHMMSS)
  --open-firewall        open the panel port in firewalld, ufw or csf
  --no-haproxy-snippet   do not create or print anything for HAProxy
  --apply-haproxy        merge the rules into haproxy.cfg if `haproxy -c` accepts the result
                         (keeps a copy of the old file; HAProxy is not reloaded)
  --frontend NAME        with --apply-haproxy: only this frontend; can be repeated
  --upgrade              replace the program files of an existing install, keep its data
  --uninstall            stop and remove the panel; settings and data stay unless --purge is given
  --purge                with --uninstall: also delete /etc/serverperimeter and /var/lib/serverperimeter
  --dry-run              do everything inside --dir: no service, nothing under /etc or /var, nothing started
  --force                continue on an operating system that is not supported, or without HAProxy
  -h, --help             this text
EOF
}

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
value() { [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --dir) value "$@"; DIR=${2%/}; shift ;;
        --port) value "$@"; PORT=$2; shift ;;
        --user-name) value "$@"; ADMIN=$2; shift ;;
        --frontend) value "$@"; FRONTENDS+=("$2"); shift ;;
        --install-haproxy) GET_HAPROXY=1 ;;
        --open-firewall) OPEN_FW=1 ;;
        --front) value "$@"; FRONT=$2; shift
            case $FRONT in
                plan|apply) ;;
                rollback) if [[ ${2:-} =~ ^(front-)?[0-9]{8}-[0-9]{6}$ ]]; then STAMP=$2; shift; fi ;;
                *) die "--front: plan, apply or rollback" ;;
            esac ;;
        --no-haproxy-snippet) SNIPPET=0 ;;
        --apply-haproxy) APPLY=1 ;;
        --upgrade) MODE=upgrade ;;
        --uninstall) MODE=uninstall ;;
        --purge) PURGE=1 ;;
        --dry-run) DRY=1 ;;
        --force) FORCE=1 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

# ---------- what we were asked to do ----------

[[ $DIR =~ ^/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$ && $DIR != *..* ]] || die "--dir must be a full path at least two levels deep, using letters, digits, . _ -"
[ -z "$PORT" ] || [[ $PORT =~ ^[0-9]{1,5}$ && $PORT -ge 1 && $PORT -le 65535 ]] || die "--port must be between 1 and 65535"
[[ $ADMIN =~ ^[A-Za-z0-9][A-Za-z0-9._-]{1,31}$ ]] || die "--user-name: 2 to 32 letters, digits, . _ -"
[ $APPLY = 0 ] || [ $SNIPPET = 1 ] || die "--apply-haproxy and --no-haproxy-snippet contradict each other"
[ $PURGE = 0 ] || [ $MODE = uninstall ] || die "--purge only works with --uninstall"
[ $DRY = 0 ] || [ $MODE = install ] || die "--dry-run only works for a new install"
[ $DRY = 0 ] || [ $GET_HAPROXY$OPEN_FW = 00 ] || die "--dry-run changes nothing on the server; leave out --install-haproxy and --open-firewall"
[ -z "$FRONT" ] || [ $MODE = install ] || die "--front cannot be combined with --upgrade or --uninstall"
[ "$FRONT" != apply ] || [ $DRY = 0 ] || die "use --front plan to see what --front apply would do"
[ "$FRONT" != apply ] || [ $SNIPPET$APPLY = 10 ] || die "--front apply writes haproxy.cfg itself; leave out --apply-haproxy and --no-haproxy-snippet"

[ "$(uname -m)" = x86_64 ] || die "this package is for x86_64; this server is $(uname -m)"
[ -x "$SRC/serverperimeter" ] || die "$SRC is not a complete ServerPerimeter package: the program is missing"

# The program of this package, before it is installed. Without a config.json nothing names the data directory yet.
engine() { SERVERPERIMETER_HOME=$SRC SP_DATA_DIR=$([ -f /etc/serverperimeter/config.json ] || echo /var/lib/serverperimeter) "$SRC/serverperimeter" "$@"; }
front() { engine front "$@"; }

if [ "$FRONT" = plan ]; then
    [ "$(id -u)" = 0 ] || warn "not running as root: programs that hold ports cannot be named"
    front plan
    exit
fi

CONF=/etc/serverperimeter/config.json
DATA=/var/lib/serverperimeter
UNIT=/etc/systemd/system/serverperimeter.service
if [ $DRY = 1 ]; then
    CONF=$DIR/etc/serverperimeter/config.json
    DATA=$DIR/data
    UNIT=$DIR/etc/systemd/system/serverperimeter.service
else
    [ "$(id -u)" = 0 ] || die "run as root"
    command -v systemctl >/dev/null || die "systemd is required"
    [ ! -e /etc/systemd/system/haproxymanager.service ] || die "this server runs the panel as haproxymanager.service, which this installer does not manage"
fi
export SERVERPERIMETER_CONFIG=$CONF

version_in() { [ ! -f "$1/VERSION" ] || awk 'NR==1' "$1/VERSION"; }
old_version_in() { [ ! -f "$1/hpm/version.py" ] || awk -F'"' '/^__version__/{print $2}' "$1/hpm/version.py"; }
# the installed program
panel() { SERVERPERIMETER_HOME=$DIR "$DIR/serverperimeter" "$@"; }
snippet() { panel snippet "$@"; }

if [ "$FRONT" = rollback ]; then
    [ -x "$DIR/serverperimeter" ] && [ -f "$CONF" ] || die "no ServerPerimeter install in $DIR"
    panel front rollback ${STAMP:+"$STAMP"} || exit 1
    exit 0
fi

# ---------- uninstall ----------

if [ $MODE = uninstall ]; then
    [ -x "$DIR/serverperimeter" ] && [ -f "$DIR/VERSION" ] || die "no ServerPerimeter install in $DIR"
    CERT_TIMER=/etc/systemd/system/serverperimeter-certsync.timer
    if [ -e $CERT_TIMER ] && [ $FORCE = 0 ]; then
        die "HAProxy stands in front of the web server because of --front apply, and the panel copies renewed certificates to it.
Put the web server back first: install.sh --front rollback.  With --force HAProxy stays, and certificates are no longer renewed there."
    fi
    step "Removing ServerPerimeter from $DIR"
    if ! grep -qs 'HPM-DECISION' "$(panel config get haproxy_cfg)"; then
        say "haproxy.cfg does not use the panel."
    elif [ $APPLY = 1 ]; then
        snippet remove || die "nothing was removed"
    else
        warn "haproxy.cfg still contains the panel's rules. Existing blocks stay active, and visitors who get the
challenge page cannot pass it once the panel is gone. Remove the rules first (--uninstall --apply-haproxy, or by hand)."
        [ $FORCE = 1 ] || die "nothing was removed; add --force to continue anyway"
    fi
    systemctl disable --now serverperimeter.service 2>/dev/null || true
    if [ -e $CERT_TIMER ]; then
        systemctl disable --now serverperimeter-certsync.timer 2>/dev/null || true
        rm -f $CERT_TIMER "${CERT_TIMER%.timer}.service"
    fi
    panel logsetup remove || true
    rm -f "$UNIT"
    systemctl daemon-reload
    for x in "${CODE[@]}" "${OLD_CODE[@]}" haproxy-snippet feedcache; do
        rm -rf "${DIR:?}/$x"
    done
    rmdir "$DIR" 2>/dev/null || say "Other files were left in $DIR."
    if [ $PURGE = 1 ]; then
        rm -rf /etc/serverperimeter /var/lib/serverperimeter
        say "Settings and data were deleted."
    else
        say "Settings ($CONF) and data ($DATA) were kept."
    fi
    say "Left in place: /etc/haproxy/hpm, /etc/haproxy/hpm.lua and the country/ASN maps. Delete them once haproxy.cfg no longer uses them."
    exit 0
fi

# ---------- checks ----------

step "Checking this server"
VERSION=$(version_in "$SRC")
[ -n "$VERSION" ] || die "$SRC is not a complete ServerPerimeter package"

OS_ID=unknown OS_VER='' OS_NAME=unknown
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    eval "$(. /etc/os-release; printf 'OS_ID=%q OS_VER=%q OS_NAME=%q' "${ID:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-}")"
fi
SUPPORTED="RHEL, AlmaLinux, Rocky Linux, CentOS Stream, CloudLinux and Oracle Linux 8, 9 or 10, Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04"
short() { printf '%s' "$1" | awk -F. '{print $1"."$2}'; }
# awk reads to the end: leaving early can kill haproxy with SIGPIPE, which pipefail turns into exit status 141
haproxy_version() { haproxy -v 2>/dev/null | awk 'NR==1 {for (i = 1; i < NF; i++) if ($i == "version") {print $(i+1); break}}'; }
haproxy_lua() { local b; b=$(haproxy -vv 2>/dev/null); [[ $b == *"Built with Lua"* ]]; }
old_haproxy() { [[ $(short "$(haproxy_version)") =~ ^(0\.|1\.[0-7]$) ]]; }
missing_here() {     # what an unsupported system lacks, measured on this server
    if engine detect >/dev/null 2>&1; then say "  C library new enough for the program: yes"
    else say "  C library new enough for the program (glibc 2.28): no"; fi
    if ! command -v haproxy >/dev/null; then say "  HAProxy 1.8 or newer with Lua: missing, HAProxy is not installed"
    elif old_haproxy; then say "  HAProxy 1.8 or newer with Lua: missing, found $(haproxy_version)"
    elif ! haproxy_lua; then say "  HAProxy 1.8 or newer with Lua: missing, $(haproxy_version) is built without Lua"
    else say "  HAProxy 1.8 or newer with Lua: found ($(haproxy_version))"; fi
}
case "$OS_ID:$OS_VER" in
    rhel:[89]|rhel:[89].*|almalinux:[89]|almalinux:[89].*|rocky:[89]|rocky:[89].*|centos:[89]|cloudlinux:[89]|cloudlinux:[89].*|ol:[89]|ol:[89].*|\
    rhel:10|rhel:10.*|almalinux:10|almalinux:10.*|rocky:10|rocky:10.*|centos:10|cloudlinux:10|cloudlinux:10.*|ol:10|ol:10.*|\
    debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) say "System:  $OS_NAME" ;;
    *) if [ $FORCE = 1 ] || [ $DRY = 1 ]; then warn "$OS_NAME is not a supported system"
       else
           say "$OS_NAME is not supported. What the panel needs, on this server:"
           missing_here
           die "supported systems: $SUPPORTED. If nothing above is missing, --force tries it anyway"
       fi ;;
esac

engine detect >/dev/null || die "the program does not run on this system"
WHO=$(front state)       # fronted, web, empty, other: who holds ports 80 and 443
case "$WHO" in
    fronted) say "Ports:   HAProxy is in front" ;;
    web) say "Ports:   the web server holds 80/443" ;;
    empty) say "Ports:   80 and 443 are free" ;;
    *) say "Ports:   80/443 are used by another program" ;;
esac
HAVE_HAPROXY=1
command -v haproxy >/dev/null || HAVE_HAPROXY=0
if [ "$FRONT" = apply ] && [ "$WHO" != fronted ]; then
    if [ $HAVE_HAPROXY = 0 ]; then
        [ $GET_HAPROXY = 1 ] || die "HAProxy is not installed. Add --install-haproxy, or install it first"
        front check --without-haproxy || die "--front apply is not possible here; --front plan shows how to do it by hand"
    else
        front check || die "--front apply is not possible here; --front plan shows how to do it by hand"
    fi
fi

alternatives() {
    say "Alternatives:"
    case "$OS_ID" in debian|ubuntu) say "  - newer packages for Debian and Ubuntu: https://haproxy.debian.net/" ;; esac
    say "  - build a release from https://www.haproxy.org/ with USE_LUA=1; docs/haproxy-compat.md has the options and tested versions"
}
if [ $HAVE_HAPROXY = 0 ] && [ $GET_HAPROXY = 1 ]; then
    step "Installing HAProxy from the packages of $OS_NAME"
    PKGS=(haproxy)
    if ! command -v rsyslogd >/dev/null && ! command -v syslog-ng >/dev/null; then PKGS+=(rsyslog); fi
    if command -v apt-get >/dev/null; then
        apt-get update -q >/dev/null || warn "apt-get update reported an error"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${PKGS[@]}" || die "apt-get could not install ${PKGS[*]}"
    elif command -v dnf >/dev/null; then
        dnf install -y -q "${PKGS[@]}" || die "dnf could not install ${PKGS[*]}"
    else
        die "neither apt-get nor dnf was found; install HAProxy yourself"
    fi
    hash -r
    command -v haproxy >/dev/null || die "the package was installed, but there is no haproxy program"
    systemctl enable --now rsyslog.service 2>/dev/null || true
    HAVE_HAPROXY=1 FRESH_HAPROXY=1
fi
if [ $HAVE_HAPROXY = 1 ]; then
    HA_VER=$(haproxy_version)
    say "HAProxy: $HA_VER"
    HA_SHORT=$(short "$HA_VER")
    if old_haproxy; then alternatives; die "HAProxy $HA_VER is too old; the panel needs 1.8 or newer"; fi
    haproxy_lua || { alternatives; die "this HAProxy was built without Lua, which the panel needs"; }
    case " $TESTED_HAPROXY " in
        *" $HA_SHORT "*) ;;
        *) warn "HAProxy $HA_SHORT was not tested with this version of the panel (tested: $TESTED_HAPROXY)" ;;
    esac
elif [ $FORCE = 1 ] || [ $DRY = 1 ]; then
    warn "HAProxy was not found"
else
    if [ "$WHO" = web ]; then
        step "HAProxy is missing, and a web server holds ports 80 and 443"
        front plan
        say
        die "nothing was installed. To install everything and switch: install.sh --install-haproxy --front apply"
    fi
    die "HAProxy was not found. Add --install-haproxy, or install and start it first"
fi

INSTALLED=$(version_in "$DIR")
[ -n "$INSTALLED" ] || INSTALLED=$(old_version_in "$DIR")
if [ $MODE = upgrade ]; then
    [ -n "$INSTALLED" ] && [ -f "$CONF" ] || die "no ServerPerimeter install in $DIR to upgrade"
    [ "$SRC" != "$DIR" ] || die "run --upgrade from the unpacked new version, not from $DIR"
    say "Upgrade: $INSTALLED -> $VERSION"
elif [ -n "$INSTALLED" ] && [ "$INSTALLED" != "$VERSION" ]; then
    die "$DIR contains version $INSTALLED; use --upgrade to replace it with $VERSION"
fi

switch_front() {
    step "Putting HAProxy in front of the web server"
    panel front apply || die "HAProxy was not put in front; the web server runs as before. The panel itself is installed"
}
# a second run only for the switch: leave the running panel alone
if [ "$FRONT" = apply ] && [ "$INSTALLED" = "$VERSION" ] && [ -f "$CONF" ] && [ -x "$DIR/serverperimeter" ]; then
    switch_front
    exit 0
fi

free_port() {
    command -v ss >/dev/null || return 0
    [ -z "$(ss -Hltn "sport = :$1" 2>/dev/null)" ] || { warn "port $1 is in use"; return 1; }
}
if [ $DRY = 0 ] && [ ! -f "$CONF" ]; then
    free_port "${PORT:-6969}" || die "choose another port with --port"
    free_port 6970 || die "port 6970 on 127.0.0.1 is needed for the challenge check"
fi

if [ ! -f "$SRC/static/dist/bundle.wasm" ]; then
    [ $DRY = 0 ] || die "static/dist is missing and a dry run does not build it"
    [ -f "$SRC/web/package.json" ] && command -v npm >/dev/null \
        || die "the built web interface (static/dist) is missing. Use a release package, or install Node.js and npm to build it here"
    step "Building the web interface"
    (cd "$SRC/web" && npm ci && npm run build)
fi

# ---------- program files ----------

umask 022
mkdir -p "$DIR"
if [ $DRY = 1 ]; then
    export TMPDIR=$DIR/tmp
    mkdir -p "$TMPDIR"
fi
install -d -m 700 "$DATA" "$DATA/backups"

RUNNING=0
if [ $DRY = 0 ] && systemctl is-active --quiet serverperimeter.service; then RUNNING=1; fi

if [ $MODE = upgrade ]; then
    KEEP=$DATA/backups/code-$INSTALLED-$(date +%Y%m%d-%H%M%S).tar.gz
    (cd "$DIR" && tar --ignore-failed-read --exclude=__pycache__ --exclude=venv -czf "$KEEP" "${CODE[@]}" "${OLD_CODE[@]}" 2>/dev/null)
    chmod 600 "$KEEP"
    say "Copy of the old program files: $KEEP"
    go_back() { say "The upgrade did not finish. To go back: tar -C $DIR -xzf $KEEP && systemctl restart serverperimeter"; }
    trap '[ $? = 0 ] || go_back' EXIT
fi

if [ $RUNNING = 1 ]; then
    systemctl stop serverperimeter.service
fi
if [ "$SRC" != "$DIR" ]; then
    step "Copying program files to $DIR"
    for x in "${CODE[@]}" "${OLD_CODE[@]}"; do rm -rf "${DIR:?}/$x"; done
    (cd "$SRC" && tar -cf - "${CODE[@]}") | tar -C "$DIR" --no-same-owner -xf -
fi

# ---------- configuration ----------

if [ ! -f "$CONF" ]; then
    step "Writing $CONF"
    SOCK=
    if [ -r /etc/haproxy/haproxy.cfg ]; then SOCK=$(snippet socket); fi
    if [ -z "$SOCK" ]; then
        SOCK=/var/lib/haproxy/stats
        [ -d /var/lib/haproxy ] || SOCK=/run/haproxy/admin.sock
    fi
    panel config set "stats_socket=$SOCK" cert=auto "listen_port=${PORT:-6969}" "data_dir=$DATA" \
        server_ip=auto protected_asns=AS13335 >/dev/null
elif [ -n "$PORT" ]; then
    panel config set "listen_port=$PORT" >/dev/null
fi
PORT=$(panel config get listen_port)

step "Preparing the database"
panel migrate up
CREATED=
if [ -z "$(panel user list)" ]; then
    CREATED=$(panel user add "$ADMIN" --role admin </dev/null)
fi

step "Service"
mkdir -p "$(dirname "$UNIT")"
sed -e "s|@DIR@|$DIR|g" -e "s|@CONFIG@|$CONF|g" "$DIR/deploy/systemd/serverperimeter.service.tpl" > "$UNIT"
say "Wrote $UNIT"

# ---------- HAProxy ----------

if [ $SNIPPET = 1 ]; then
    step "HAProxy"
    SNIP=$DIR/haproxy-snippet
    snippet render "$SNIP"
    if [ $DRY = 0 ]; then
        snippet files
        panel logsetup || warn "the request log needs a step by hand (see above)"
        if [ $APPLY = 1 ]; then
            if snippet apply ${FRONTENDS[@]+"${FRONTENDS[@]}"}; then
                # A package this run installed served nobody yet, so starting it cannot interrupt anything.
                # An HAProxy that was there before is left alone: its administrator reloads it.
                if [ "${FRESH_HAPROXY:-0}" = 1 ] && ! systemctl is-active --quiet haproxy; then
                    systemctl enable --now haproxy >/dev/null 2>&1 && say "HAProxy was enabled and started." \
                        || warn "HAProxy did not start: journalctl -u haproxy"
                fi
            else
                warn "haproxy.cfg was not changed; add the rules by hand (see below)"
            fi
        fi
    fi
fi

# printed before the start, so the password is not lost if the service fails
if [ -n "$CREATED" ]; then
    printf '\n----------------------------------------------------------------\n'
    printf 'First admin (the password is shown only now):\n  %s\n' "$CREATED"
    printf -- '----------------------------------------------------------------\n'
fi

# ---------- start ----------

if [ $DRY = 1 ]; then
    rm -rf "$TMPDIR"
    step "Dry run finished"
    say "Everything is in $DIR. The service was not installed or started and HAProxy was not touched."
else
    systemctl daemon-reload
    systemctl enable --quiet serverperimeter.service
    systemctl restart serverperimeter.service
    ready=0
    for _ in $(seq 30); do
        # the port opens once everything else has started
        if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then ready=1; break; fi
        sleep 1
    done
    [ $ready = 1 ] || die "the panel did not answer on port $PORT. Look at: journalctl -u serverperimeter -n 50"
    IP=$(panel config get server_ip)
    case $IP in *:*) IP="[$IP]" ;; esac
    step "ServerPerimeter $VERSION is running"
    say "Open https://$IP:$PORT/ (the certificate is self-signed unless you set your own)."

    # ---------- firewall and SELinux ----------

    FW=$(panel detect --firewall)
    case "$FW" in
        firewalld) FW_CMD="firewall-cmd --permanent --add-port=$PORT/tcp && firewall-cmd --reload" ;;
        ufw) FW_CMD="ufw allow $PORT/tcp" ;;
        csf) FW_CMD="add $PORT to TCP_IN and TCP6_IN in /etc/csf/csf.conf, then: csf -r" ;;
        *) FW_CMD= ;;
    esac
    if [ -z "$FW" ]; then
        say "No active firewall was found on this server. If your provider has one, open TCP port $PORT there."
    elif [ $OPEN_FW = 0 ]; then
        say "Firewall ($FW): to open the panel port: $FW_CMD"
    else
        case "$FW" in
            firewalld) firewall-cmd --quiet --permanent --add-port="$PORT/tcp" && firewall-cmd --quiet --reload ;;
            ufw) ufw allow "$PORT/tcp" >/dev/null ;;
            csf) if ! awk -F'"' -v p="$PORT" '/^TCP_IN *=/ {n = split($2, a, ","); for (i = 1; i <= n; i++) if (a[i] == p) f = 1} END {exit !f}' /etc/csf/csf.conf; then
                     cp -p /etc/csf/csf.conf "$DATA/backups/csf.conf-$(date +%Y%m%d-%H%M%S)"
                     sed -i -E "s/^(TCP6?_IN *= *\"[^\"]*)\"/\1,$PORT\"/; s/^(TCP6?_IN *= *\"),/\1/" /etc/csf/csf.conf
                 fi
                 csf -r >/dev/null ;;
        esac && say "Firewall ($FW): port $PORT is open." || warn "the firewall was not changed: $FW_CMD"
    fi
    if [ "$FRONT" != apply ] && [ "$(getenforce 2>/dev/null)" = Enforcing ] && [[ $(getsebool haproxy_connect_any 2>/dev/null) == *off ]]; then
        say "SELinux: HAProxy must be allowed to reach the panel and the web server: setsebool -P haproxy_connect_any 1"
    fi
fi

if [ "$FRONT" = apply ] && [ "$WHO" != fronted ]; then
    switch_front
    step "Still to do"
    say "Country and network owner data (DB-IP Lite, about 15 MB; run it monthly from cron): $DIR/serverperimeter geoip"
elif [ $SNIPPET = 1 ] && [ $MODE = install ]; then
    if [ "$WHO" = web ]; then
        step "HAProxy is not in front yet"
        front plan
    fi
    step "Still to do, by hand"
    if [ $DRY = 0 ] && grep -qs 'HPM-DECISION' "$(panel config get haproxy_cfg)"; then
        say "1. Look at the panel's rules in haproxy.cfg."
    elif [ "$WHO" = web ]; then
        say "1. Put HAProxy in front (see above): install.sh --front apply"
    elif [ "$WHO" = empty ]; then
        cat <<EOF
1. HAProxy has no sites yet. If a web server will run on this server, install it with its normal ports and run:
     install.sh --front apply
   If the applications run elsewhere, use $SNIP/example-haproxy.cfg as /etc/haproxy/haproxy.cfg and
   replace the values in <angle brackets>. This creates the certificate files it refers to:
     $DIR/serverperimeter certsync --no-reload
EOF
    else
        cat <<EOF
1. Add the rules to haproxy.cfg (each file explains its lines):
     $SNIP/1-global.cfg            into the global section (skip lines you already have)
     $SNIP/2-frontend-*.cfg        at the top of each HTTP frontend, before other http-request and use_backend lines
     $SNIP/3-backends.cfg          at the end of the file
   A complete example is in $SNIP/example-haproxy.cfg.
   Or let the installer merge them: install.sh --apply-haproxy
EOF
    fi
    cat <<EOF
2. Country and network owner data (DB-IP Lite, about 15 MB; run it monthly):
     $DIR/serverperimeter geoip --no-reload
EOF
    LOAD=reload
    if [ "$(date +%z)" != +0000 ]; then
        LOAD=restart
        cat <<EOF
3. This server's clock is not on UTC. The panel needs UTC times from HAProxy:
     mkdir -p /etc/systemd/system/haproxy.service.d
     cp $DIR/deploy/systemd/haproxy-utc.conf /etc/systemd/system/haproxy.service.d/serverperimeter-utc.conf
     systemctl daemon-reload
EOF
    fi
    systemctl is-active --quiet haproxy.service 2>/dev/null || LOAD="enable --now"
    cat <<EOF
Last, check and load:
     haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl $LOAD haproxy
The setup page of the panel checks all of these.
EOF
fi
