#!/bin/bash
# ServerPerimeter: downloads the current package and starts its installer.
#   curl -fsSL https://install.serverperimeter.com | bash                 looks at the server, says what it will do, asks
#   curl -fsSL https://install.serverperimeter.com | bash -s -- -y        the same without the question
#   curl -fsSL https://install.serverperimeter.com | bash -s -- OPTIONS   the options of install.sh, passed on as they are
# Everything is in main(), called on the last line: a download that breaks off runs nothing.
set -euo pipefail

BASE=${SERVERPERIMETER_FROM:-https://install.serverperimeter.com}

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
fetch() { curl -fsSL --retry 3 --connect-timeout 15 "$BASE/$1" -o "$2" || die "could not download $BASE/$1"; }

main() {
    [ "$(id -u)" = 0 ] || die "run this as root, for example: curl -fsSL $BASE | sudo bash"
    [ "$(uname -s) $(uname -m)" = "Linux x86_64" ] || die "the package is for Linux on x86_64; this is $(uname -s) $(uname -m)"
    for x in curl tar gzip sha256sum systemctl; do command -v $x >/dev/null || die "$x is missing on this server"; done

    TMP=$(mktemp -d /var/tmp/serverperimeter.XXXXXXXX)
    trap 'rm -rf "$TMP"' EXIT
    fetch latest "$TMP/latest"
    local version name asked=0 state how
    version=$(tr -d '[:space:]' <"$TMP/latest")
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$BASE/latest does not name a version"
    name=serverperimeter-$version
    say "Downloading ServerPerimeter $version"
    fetch "$name.tar.gz" "$TMP/$name.tar.gz"
    fetch "$name.tar.gz.sha256" "$TMP/$name.tar.gz.sha256"
    (cd "$TMP" && sha256sum --quiet -c "$name.tar.gz.sha256") || die "the download is damaged; nothing was installed"
    tar -C "$TMP" --no-same-owner -xzf "$TMP/$name.tar.gz"
    cd "$TMP/$name"

    if [ "${1:-}" = -y ] || [ "${1:-}" = --yes ]; then asked=1; shift; fi
    if [ $# -gt 0 ]; then
        ./install.sh "$@" </dev/null
        return
    fi

    if [ -f /etc/serverperimeter/config.json ] && [ -x /opt/serverperimeter/serverperimeter ]; then
        how=(--upgrade)
        say "ServerPerimeter $(cat /opt/serverperimeter/VERSION) is installed here. It will be replaced by $version; settings and data stay."
    else
        # a system the program does not run on gets the explanation of install.sh
        state=$(SERVERPERIMETER_HOME=$PWD SP_DATA_DIR=$TMP ./serverperimeter front state) || state=unknown
        case $state in
            fronted)
                how=(--apply-haproxy --open-firewall)
                say "HAProxy already stands in front here. The panel will be installed and its rules added to haproxy.cfg (a copy of
the old file is kept). HAProxy is not reloaded; you do that when it suits you." ;;
            empty)
                how=(--install-haproxy --apply-haproxy --open-firewall)
                say "Ports 80 and 443 are free. HAProxy (unless it is there already) and the panel will be installed." ;;
            web)
                ./install.sh --front plan </dev/null
                how=(--install-haproxy --front apply --open-firewall)
                say
                say "All of the above will be done: HAProxy takes ports 80 and 443, your web server moves behind it. Every site is tested,
and the change is taken back by itself if one of them stops working. Sites can be unreachable for a few seconds." ;;
            *)
                how=() ;;
        esac
        [ ${#how[@]} = 0 ] || say "The port of the panel is opened in the firewall."
    fi

    if [ $asked = 0 ] && [ ${#how[@]} -gt 0 ]; then
        local answer=
        if ! { exec 3<>/dev/tty; } 2>/dev/null; then
            die "nothing was installed: there is no terminal to ask on. To agree in advance: curl -fsSL $BASE | bash -s -- -y"
        fi
        printf '\nContinue? [y/N] ' >&3
        read -r answer <&3 || true
        [[ $answer =~ ^[yY] ]] || die "nothing was installed"
    fi
    ./install.sh ${how[@]+"${how[@]}"} </dev/null
    [ ${#how[@]} -gt 0 ] && [ "${how[0]}" != --upgrade ] || return 0

    say
    say "== Country and network owner data"
    local load=()
    [ "$state" != fronted ] || load=(--no-reload)
    /opt/serverperimeter/serverperimeter geoip ${load[@]+"${load[@]}"} </dev/null \
        || say "The data could not be loaded; the panel works without it. Later: /opt/serverperimeter/serverperimeter geoip"
}

main "$@"
