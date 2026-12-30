#!/bin/bash
# cpanel-sites.sh: after cPanel & WHM is installed, creates three accounts with the test sites of provision.sh:
# a.test plain HTTP, b.test HTTP and TLS, c.test HTTP redirect to its TLS site. Certificates are self-signed.
set -euo pipefail
[ "$(cat /root/cpanel-install.rc 2>/dev/null)" = 0 ] || { echo "cPanel is not installed yet (see /root/cpanel-install.log)" >&2; exit 1; }
step() { printf '   . %s\n' "$*"; }
api() { whmapi1 --output=json "$@"; }
ok() { python3 -c 'import json,sys; d=json.load(sys.stdin); m=d.get("metadata",{}); sys.exit(0 if m.get("result")==1 else (sys.stderr.write(str(m.get("reason"))+"\n") or 1))'; }

step "licence: $(/usr/local/cpanel/cpkeyclt >/dev/null 2>&1 && echo valid || echo NOT valid), cPanel $(cat /usr/local/cpanel/version)"
mkdir -p /etc/gw-tls
for s in a b c; do
    if ! [ -d /home/gw$s ]; then
        api createacct username=gw$s domain=$s.test password="$(openssl rand -base64 18)Aa1!" plan=default | ok
    fi
    echo "site $s.test content-$s-4711" >/home/gw$s/public_html/index.html
    chown gw$s: /home/gw$s/public_html/index.html
done
step "accounts gwa, gwb, gwc"
for s in b c; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=$s.test" -addext "subjectAltName=DNS:$s.test,DNS:www.$s.test" \
        -keyout /etc/gw-tls/$s.key -out /etc/gw-tls/$s.crt 2>/dev/null
    enc() { python3 -c 'import sys,urllib.parse; print(urllib.parse.quote(open(sys.argv[1]).read()))' "$1"; }
    api installssl domain=$s.test crt="$(enc /etc/gw-tls/$s.crt)" key="$(enc /etc/gw-tls/$s.key)" | ok
done
step "certificates for b.test and c.test"
printf 'RewriteEngine On\nRewriteCond %%{HTTPS} !on\nRewriteRule ^ https://c.test%%{REQUEST_URI} [R=301,L]\n' >/home/gwc/public_html/.htaccess
chown gwc: /home/gwc/public_html/.htaccess
/scripts/restartsrv_httpd >/dev/null 2>&1 || true
for n in $(seq 30); do curl -s -o /dev/null -m 3 -H 'Host: a.test' http://127.0.0.1/ && break; sleep 1; done
step "ready"
