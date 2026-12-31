#!/bin/sh
# Installs or upgrades ServerPerimeter on OPNsense:
#   fetch -qo - https://install.serverperimeter.com/opnsense.sh | sh
set -e
FROM=${SP_FROM:-https://install.serverperimeter.com}
say() { echo "ServerPerimeter: $*"; }
[ "$(id -u)" = 0 ] || { say "run this as root" >&2; exit 1; }
[ -x /usr/local/sbin/opnsense-version ] || { say "this is not an OPNsense machine. For Linux: https://serverperimeter.com/docs" >&2; exit 1; }
[ "$(uname -m)" = amd64 ] || { say "there is a package for amd64 only" >&2; exit 1; }
DIR=$(mktemp -d /tmp/serverperimeter.XXXXXX)
trap 'rm -rf "$DIR"' EXIT
NAME=$(fetch -qo - "$FROM/opnsense.txt")
case $NAME in os-serverperimeter-[0-9]*.pkg) ;; *) say "no package name at $FROM/opnsense.txt" >&2; exit 1 ;; esac
say "fetching $NAME"
fetch -qo "$DIR/$NAME" "$FROM/$NAME"
WANT=$(fetch -qo - "$FROM/$NAME.sha256" | cut -d' ' -f1)
[ "$(sha256 -q "$DIR/$NAME")" = "$WANT" ] || { say "the file arrived damaged; nothing was installed" >&2; exit 1; }
# with the HAProxy plugin, if it is not there yet
pkg install -y "$DIR/$NAME"
say "installed. Open Services: ServerPerimeter in OPNsense: enable the panel, take a password, choose the sites."
