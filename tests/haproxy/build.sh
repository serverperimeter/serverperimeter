#!/bin/sh
# Build HAProxy releases for the compatibility tests into /opt/gw-haproxy-test/<version>/.
# Nothing is installed outside that directory.   Usage: tests/haproxy/build.sh 2.8.35 3.0.35
set -eu
ROOT=/opt/gw-haproxy-test
FLAGS="TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 USE_LUA=1"
[ $# -gt 0 ] || { echo "usage: $0 <version> ..." >&2; exit 2; }
mkdir -p "$ROOT/src" "$ROOT/run"
for v in "$@"; do
    cd "$ROOT/src"
    url="https://www.haproxy.org/download/${v%.*}/src/haproxy-$v.tar.gz"
    curl -sSfLO "$url"
    curl -sSfLO "$url.sha256"
    sha256sum -c "haproxy-$v.tar.gz.sha256"
    tar xzf "haproxy-$v.tar.gz"
    cd "haproxy-$v"
    # shellcheck disable=SC2086
    make -j"$(nproc)" $FLAGS > "../build-$v.log" 2>&1
    # shellcheck disable=SC2086
    make install-bin PREFIX="$ROOT/$v" $FLAGS >> "../build-$v.log" 2>&1
    "$ROOT/$v/sbin/haproxy" -v
done
