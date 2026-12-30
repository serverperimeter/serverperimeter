#!/bin/bash
# provision.sh <web> <behind|own> <haproxy yes|no> [time zone]: inside an instance, prepares a server as a customer would
# have it: base packages, HAProxy, a web server with three sites. Nothing here belongs to ServerPerimeter, and Python is installed only
# for the test origin of `none`: the panel must do without it.
#   behind   the web server listens on 127.0.0.1:9080/9443 and HAProxy already owns 80/443
#   own      the web server owns 80/443; HAProxy (if installed) has the configuration of its package
# Sites: a.test plain HTTP only; b.test HTTP and TLS; c.test HTTP redirect to its TLS site. Certificates are self-signed.
set -euo pipefail
# SP_REAL=1: a real server with systemd (tests/cloud). Then nothing of the test root is used: no download proxy, no
# stand-in for systemctl.
REAL=${SP_REAL:-}
if [ -n "$REAL" ]; then mkdir -p /gw; else
    [ -f /.gw-test-root ] && [ -e /gw/ready ] || { echo "not inside a test root" >&2; exit 97; }
fi
WEB=$1 ROLE=$2 HAPROXY=$3 TZONE=${4:-}
. /etc/os-release
case $ID in debian|ubuntu) FAM=deb ;; *) FAM=rpm ;; esac
export DEBIAN_FRONTEND=noninteractive
step() { printf '   . %s\n' "$*"; }

pkg() {
    if [ $FAM = deb ]; then apt-get install -y -q "$@"; else dnf install -y -q "$@"; fi >>/gw/packages.log 2>&1 \
        || { echo "package installation failed: $*" >&2; tail -n 15 /gw/packages.log >&2; exit 1; }
}

step "base packages"
if [ -n "$REAL" ]; then
    if [ $FAM = deb ]; then
        apt-get update -q >>/gw/packages.log 2>&1 || { tail -n 15 /gw/packages.log >&2; exit 1; }
        pkg curl ca-certificates openssl logrotate cron
    else
        pkg ca-certificates openssl logrotate cronie tar
    fi
else
    bash /gw/guest/downloads.sh
    if [ $FAM = deb ]; then
        rm -f /usr/sbin/policy-rc.d                 # the container image forbids service starts; a server does not
        apt-get update -q >>/gw/packages.log 2>&1 || { tail -n 15 /gw/packages.log >&2; exit 1; }
        pkg systemd systemd-sysv procps iproute2 curl ca-certificates openssl logrotate cron tzdata
    else
        # the image has curl-minimal, which conflicts with curl and is what a minimal server has too
        pkg systemd procps-ng iproute ca-certificates openssl logrotate cronie tar findutils diffutils util-linux which tzdata
    fi

    # systemd cannot run here: from now on systemctl is the stand-in, as if systemd were up
    for x in systemctl journalctl; do
        rm -f "/usr/bin/$x"
        install -m 755 "/gw/guest/$x" "/usr/bin/$x"
        [ -e "/bin/$x" ] || ln -s "/usr/bin/$x" "/bin/$x"
    done
    if [ $FAM = deb ]; then for x in systemctl journalctl; do dpkg-divert --quiet --local --no-rename --divert "/usr/bin/$x.real" --add "/usr/bin/$x"; done; fi
    mkdir -p /run/systemd/system
fi
if [ -n "$TZONE" ]; then ln -sfn "/usr/share/zoneinfo/$TZONE" /etc/localtime; echo "$TZONE" >/etc/timezone; fi

step "rsyslog"
pkg rsyslog
systemctl enable --now rsyslog

# ---------- certificates and content ----------

mkdir -p /etc/gw-tls /var/www
useradd -m webmaster                                # the sites belong to a normal user, as OpenLiteSpeed requires
for s in b c; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=$s.test" -addext "subjectAltName=DNS:$s.test" \
        -keyout /etc/gw-tls/$s.key -out /etc/gw-tls/$s.crt 2>/dev/null
    cat /etc/gw-tls/$s.crt /etc/gw-tls/$s.key >/etc/gw-tls/$s.pem
    chmod 600 /etc/gw-tls/$s.key /etc/gw-tls/$s.pem
done
for s in a b c; do
    mkdir -p /var/www/$s.test
    echo "site $s.test content-$s-4711" >/var/www/$s.test/index.html
    chown -R webmaster: /var/www/$s.test
done

if [ "$ROLE" = own ]; then HTTP=80 HTTPS=443; else HTTP=127.0.0.1:9080 HTTPS=127.0.0.1:9443; fi

# ---------- HAProxy ----------

front() {       # a working proxy as an admin would have it before ServerPerimeter
    local d=/etc/haproxy/certs sock=/var/lib/haproxy/stats http=127.0.0.1:9080
    [ $FAM = rpm ] || sock=/run/haproxy/admin.sock
    mkdir -p $d
    cp /etc/gw-tls/b.pem /etc/gw-tls/c.pem $d/
    chmod 700 $d
    cat >/etc/haproxy/haproxy.cfg <<EOF
global
    log 127.0.0.1 local2
    chroot /var/lib/haproxy
    user haproxy
    group haproxy
    daemon
    tune.ssl.default-dh-param 2048
    stats socket $sock mode 660 level admin

defaults
    mode http
    log global
    option httplog
    option dontlognull
    option forwardfor
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend fe_http
    bind :80
    http-request redirect scheme https if { hdr(host) -i c.test }
    default_backend be_http

frontend fe_https
    bind :443 ssl crt $d/ alpn http/1.1
    http-request set-header X-Forwarded-Proto https
    default_backend be_http

backend be_http
    server web1 $http
EOF
}

if [ "$HAPROXY" = yes ]; then
    step "haproxy"
    pkg haproxy
    if [ "$ROLE" = behind ]; then front; fi
    haproxy -c -q -f /etc/haproxy/haproxy.cfg
    systemctl enable haproxy
    systemctl restart haproxy
fi

# ---------- web server ----------

case $WEB:$FAM in
    none:*)
        step "test origin on 127.0.0.1:9080"
        PY=python3; [ $FAM = deb ] || PY=python3.12
        pkg $PY
        cat >/etc/systemd/system/gw-origin.service <<EOF
[Service]
ExecStart=/usr/bin/$PY /gw/guest/origin.py
[Install]
WantedBy=multi-user.target
EOF
        [ "$ROLE" = own ] || systemctl enable --now gw-origin ;;
    apache:deb)
        step "apache2"
        pkg apache2
        a2dissite -q 000-default; a2enmod -q ssl rewrite headers >/dev/null
        CONF=/etc/apache2/sites-available LOG=/var/log/apache2 ;;
    apache:rpm)
        step "httpd"
        pkg httpd mod_ssl
        # the package's own TLS site needs a certificate that its (absent) init unit would create
        openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj /CN=localhost -keyout /etc/pki/tls/private/localhost.key \
            -out /etc/pki/tls/certs/localhost.crt 2>/dev/null
        CONF=/etc/httpd/conf.d LOG=/var/log/httpd ;;
    nginx:*)
        step "nginx"
        pkg nginx
        rm -f /etc/nginx/sites-enabled/default
        CONF=/etc/nginx/conf.d ;;
    openlitespeed:*)
        step "openlitespeed (repository of LiteSpeed Technologies)"
        curl -fsSL https://repo.litespeed.sh -o /gw/litespeed-repo.sh
        bash /gw/litespeed-repo.sh >>/gw/packages.log 2>&1 || { tail -n 15 /gw/packages.log >&2; exit 1; }
        pkg openlitespeed ;;
esac

case $WEB in
    apache)
        P80=${HTTP##*:} P443=${HTTPS##*:}
        if [ "$ROLE" = behind ]; then
            if [ $FAM = deb ]; then printf 'Listen %s\nListen %s\n' "$HTTP" "$HTTPS" >/etc/apache2/ports.conf
            else sed -i "s/^Listen 80$/Listen $HTTP/" /etc/httpd/conf/httpd.conf; sed -i "s/^Listen 443 https$/Listen $HTTPS https/; s/_default_:443/_default_:9443/" /etc/httpd/conf.d/ssl.conf; fi
        fi
        vhost() { printf '<VirtualHost *:%s>\n    ServerName %s\n    DocumentRoot /var/www/%s\n    CustomLog %s/%s.log combined\n%s\n    <Directory /var/www/%s>\n        Require all granted\n    </Directory>\n</VirtualHost>\n' \
            "$1" "$2" "$2" "$LOG" "$2" "$3" "$2"; }
        tls() { printf '    SSLEngine on\n    SSLCertificateFile /etc/gw-tls/%s.crt\n    SSLCertificateKeyFile /etc/gw-tls/%s.key' "$1" "$1"; }
        vhost "$P80" a.test "" >"$CONF/a.test.conf"
        { vhost "$P80" b.test ""; vhost "$P443" b.test "$(tls b)"; } >"$CONF/b.test.conf"
        if [ "$ROLE" = own ]; then R='    Redirect permanent / https://c.test/'; else R=; fi
        { vhost "$P80" c.test "$R"; vhost "$P443" c.test "$(tls c)"; } >"$CONF/c.test.conf"
        if [ $FAM = deb ]; then a2ensite -q a.test b.test c.test >/dev/null; systemctl enable apache2; systemctl restart apache2
        else systemctl enable httpd; systemctl restart httpd; fi ;;
    nginx)
        srv() { printf 'server {\n    listen %s;\n    server_name %s;\n    root /var/www/%s;\n    access_log /var/log/nginx/%s.log;\n%s\n}\n' "$1" "$2" "$2" "$2" "$3"; }
        tls() { printf '    ssl_certificate /etc/gw-tls/%s.crt;\n    ssl_certificate_key /etc/gw-tls/%s.key;' "$1" "$1"; }
        srv "$HTTP" a.test "" >$CONF/a.test.conf
        { srv "$HTTP" b.test ""; srv "$HTTPS ssl" b.test "$(tls b)"; } >$CONF/b.test.conf
        if [ "$ROLE" = own ]; then R='    return 301 https://c.test$request_uri;'; else R=; fi
        { srv "$HTTP" c.test "$R"; srv "$HTTPS ssl" c.test "$(tls c)"; } >$CONF/c.test.conf
        # EL: nginx.conf itself holds the welcome site
        awk '/^    server \{/{skip=1} !skip{print} skip && /^    \}/{skip=0}' /etc/nginx/nginx.conf >/gw/nginx.conf
        cat /gw/nginx.conf >/etc/nginx/nginx.conf
        nginx -t -q
        systemctl enable nginx; systemctl restart nginx ;;
    openlitespeed)
        L=/usr/local/lsws
        A80='*:80' A443='*:443'
        [ "$ROLE" = own ] || { A80=$HTTP; A443=$HTTPS; }
        # drop the example site and its listener, then add ours
        awk '/^(listener|virtualhost|virtualHost|vhTemplate) /{skip=1} !skip{print} skip && /^}/{skip=0}' $L/conf/httpd_config.conf >$L/conf/httpd_config.conf.new
        for s in a b c; do
            mkdir -p $L/conf/vhosts/$s.test
            printf 'virtualhost %s.test {\n  vhRoot                  /var/www/%s.test/\n  configFile              conf/vhosts/%s.test/vhconf.conf\n  allowSymbolLink         1\n  enableScript            0\n  restrained              1\n}\n\n' $s $s $s >>$L/conf/httpd_config.conf.new
            {
                printf 'docRoot                   $VH_ROOT/\nvhDomain                  %s.test\nindex  {\n  useServer               0\n  indexFiles              index.html\n}\n' $s
                printf 'accesslog /var/log/ols-%s.test.log {\n  useServer               0\n  logFormat               "%%h %%l %%u %%t \\"%%r\\" %%>s %%b \\"%%{Referer}i\\" \\"%%{User-Agent}i\\""\n  rollingSize             10M\n}\n' $s
                [ $s = a ] || printf 'vhssl  {\n  keyFile                 /etc/gw-tls/%s.key\n  certFile                /etc/gw-tls/%s.crt\n}\n' $s $s
                if [ $s = c ] && [ "$ROLE" = own ]; then printf 'rewrite  {\n  enable                  1\n  rules                   <<<END_rules\nRewriteCond %%{HTTPS} !on\nRewriteRule ^/?(.*)$ https://c.test/$1 [R=301,L]\n  END_rules\n}\n'; fi
            } >$L/conf/vhosts/$s.test/vhconf.conf
        done
        {
            printf 'listener Default {\n  address                 %s\n  secure                  0\n  map                     a.test a.test\n  map                     b.test b.test\n  map                     c.test c.test\n}\n\n' "$A80"
            printf 'listener SSL {\n  address                 %s\n  secure                  1\n  keyFile                 /etc/gw-tls/b.key\n  certFile                /etc/gw-tls/b.crt\n  map                     b.test b.test\n  map                     c.test c.test\n}\n' "$A443"
        } >>$L/conf/httpd_config.conf.new
        cat $L/conf/httpd_config.conf.new >$L/conf/httpd_config.conf
        rm $L/conf/httpd_config.conf.new
        chown -R lsadm:lsadm $L/conf/vhosts
        chmod 644 /etc/gw-tls/*
        systemctl enable lsws 2>/dev/null || systemctl enable lshttpd
        systemctl restart lsws 2>/dev/null || systemctl restart lshttpd ;;
esac
# directories made before the web server's package existed carry no label a confined web server may read
if [ -n "$REAL" ] && command -v restorecon >/dev/null; then restorecon -R /var/www /etc/gw-tls 2>/dev/null || true; fi
# daemons that fork report success before they listen
if [ "$WEB" != none ] || [ "$ROLE" = behind ]; then
    to=$HTTP; [[ $to == *:* ]] || to=127.0.0.1:$to
    for n in $(seq 40); do
        if curl -s -m 2 -o /dev/null -H "Host: a.test" "http://$to/"; then break; fi
        [ "$n" -lt 40 ] || { echo "the web server does not answer on $to" >&2; exit 1; }
        sleep 0.5
    done
fi
step "ready"
