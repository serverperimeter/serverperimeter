#!/bin/bash
# rootfs.sh <distribution> [--refresh]: unpacks a minimal root filesystem to <state>/rootfs/<distribution>.
# Ubuntu: base tarball from cdimage.ubuntu.com, checked against SHA256SUMS. The others: the distribution's official
# container image, taken from the registry with curl; every layer is checked against the sha256 in the manifest.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
[ $# -ge 1 ] || die "usage: rootfs.sh <$(echo "$DISTROS" | tr ' ' '|')> [--refresh]"
NAME=$1
known_distro "$NAME"
DST=$STATE/rootfs/$NAME DL=$STATE/cache/images
if [ "${2:-}" = --refresh ]; then rm -rf "$DST"; elif [ -f "$DST/.gw-test-root" ]; then echo "$DST"; exit 0; fi

json() { python3 -c 'import json, sys; d = json.load(sys.stdin); print("\n".join(eval(sys.argv[1])))' "$1"; }
get() { curl -fsSL --retry 3 --connect-timeout 20 -m 600 "$@"; }
layers() {      # registry repository tag -> digests of the amd64 image, bottom first
    local reg=$1 repo=$2 ref=$3 auth=() m d
    local accept='Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
    if [ "$reg" = registry-1.docker.io ]; then
        auth=(-H "Authorization: Bearer $(get "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$repo:pull" | json '[d["token"]]')")
    fi
    m=$(get ${auth[@]+"${auth[@]}"} -H "$accept" "https://$reg/v2/$repo/manifests/$ref")
    d=$(json '[x["digest"] for x in d.get("manifests", []) if x["platform"]["architecture"] == "amd64" and x["platform"]["os"] == "linux"][:1]' <<<"$m")
    if [ -n "$d" ]; then m=$(get ${auth[@]+"${auth[@]}"} -H "$accept" "https://$reg/v2/$repo/manifests/$d"); fi
    for d in $(json '[x["digest"] for x in d["layers"]]' <<<"$m"); do
        if [ ! -e "$DL/${d#sha256:}" ]; then
            get ${auth[@]+"${auth[@]}"} -o "$DL/${d#sha256:}.part" "https://$reg/v2/$repo/blobs/$d"
            echo "${d#sha256:}  $DL/${d#sha256:}.part" | sha256sum -c --quiet >&2
            mv "$DL/${d#sha256:}.part" "$DL/${d#sha256:}"
        fi
        echo "${d#sha256:}"
    done
}

mkdir -p "$DL" "$STATE/rootfs"
case $NAME in
    ubuntu-*)
        url=https://cdimage.ubuntu.com/ubuntu-base/releases/${NAME#ubuntu-}/release
        line=$(get "$url/SHA256SUMS" | awk '/-base-amd64\.tar\.gz$/' | awk '{v = $2; gsub(/^.*ubuntu-base-|-base-.*$/, "", v); print v "\t" $0}' | sort -V | tail -n 1 | cut -f2-)
        file=${line##*\*}
        [ -n "$file" ] || die "no amd64 tarball in $url"
        if ! (cd "$DL" && sha256sum -c --quiet <<<"$line") >/dev/null 2>&1; then
            get -o "$DL/$file" "$url/$file"
            (cd "$DL" && sha256sum -c --quiet <<<"$line")
        fi
        files=$file ;;
    debian-12) files=$(layers registry-1.docker.io library/debian 12) ;;
    almalinux-*) files=$(layers registry-1.docker.io library/almalinux "${NAME#almalinux-}") ;;
    centos-stream-9) files=$(layers quay.io centos/centos stream9) ;;
esac
[ -n "$files" ] || die "no image layers found for $NAME"

rm -rf "$DST" "$DST.part"
mkdir -p "$DST.part"
for f in $files; do tar -C "$DST.part" --numeric-owner --xattrs --xattrs-include='security.capability' --exclude='dev/*' -xf "$DL/$f"; done
[ -e "$DST.part/etc/os-release" ] || die "the image of $NAME has no /etc/os-release"
printf '%s\n' "$NAME" $files >"$DST.part/.gw-test-root"        # required by lib.sh before anything runs in it
mv "$DST.part" "$DST"
echo "$DST"
