#!/bin/bash
# domain-site.sh <web> <lineage> <name>...: adds one site per real host name to the web server, as a copy of b.test's
# site with the certificate of /etc/letsencrypt/live/<lineage>/ (the layout certbot leaves). Works before and after
# `install.sh --front apply`, because the copy inherits whatever ports the site of b.test has by then.
set -euo pipefail
WEB=$1 LIVE=/etc/letsencrypt/live/$2; shift 2
[ -s "$LIVE/fullchain.pem" ] && [ -s "$LIVE/privkey.pem" ] || { echo "no certificate in $LIVE" >&2; exit 1; }
chmod 755 /etc/letsencrypt /etc/letsencrypt/live "$LIVE"; chmod 644 "$LIVE/fullchain.pem"; chmod 640 "$LIVE/privkey.pem"
clone() { sed -e "s/b\\.test/$2/g" -e "s#/etc/gw-tls/b\\.crt#$LIVE/fullchain.pem#g" -e "s#/etc/gw-tls/b\\.key#$LIVE/privkey.pem#g" "$1"; }
for NAME in "$@"; do
    mkdir -p "/var/www/$NAME"
    echo "site $NAME content-b-4711" >"/var/www/$NAME/index.html"
    chown -R webmaster: "/var/www/$NAME"
    case $WEB in
        apache)
            if [ -d /etc/apache2/sites-available ]; then
                clone /etc/apache2/sites-available/b.test.conf "$NAME" >"/etc/apache2/sites-available/$NAME.conf"
                a2ensite -q "$NAME" >/dev/null
            else
                clone /etc/httpd/conf.d/b.test.conf "$NAME" >"/etc/httpd/conf.d/$NAME.conf"
            fi ;;
        nginx) clone /etc/nginx/conf.d/b.test.conf "$NAME" >"/etc/nginx/conf.d/$NAME.conf" ;;
        openlitespeed)
            L=/usr/local/lsws
            mkdir -p "$L/conf/vhosts/$NAME"
            clone "$L/conf/vhosts/b.test/vhconf.conf" "$NAME" >"$L/conf/vhosts/$NAME/vhconf.conf"
            chmod 644 "$LIVE/privkey.pem"                           # OpenLiteSpeed reads the key as its own user
            if ! grep -q "^virtualhost $NAME " "$L/conf/httpd_config.conf"; then
                printf '\nvirtualhost %s {\n  vhRoot                  /var/www/%s/\n  configFile              conf/vhosts/%s/vhconf.conf\n  allowSymbolLink         1\n  enableScript            0\n  restrained              1\n}\n' \
                    "$NAME" "$NAME" "$NAME" >>"$L/conf/httpd_config.conf"
                sed -i "s/^\\( *map  *\\)b\\.test b\\.test\$/&\\n\\1$NAME $NAME/" "$L/conf/httpd_config.conf"
            fi
            chown -R lsadm:lsadm "$L/conf/vhosts/$NAME" ;;
    esac
done
command -v restorecon >/dev/null && restorecon -R /var/www /etc/letsencrypt 2>/dev/null || true
case $WEB in
    apache) if [ -d /etc/apache2 ]; then apache2ctl -t 2>&1 | grep -v 'Syntax OK' || true; systemctl reload apache2; else httpd -t 2>&1 | grep -v 'Syntax OK' || true; systemctl reload httpd; fi ;;
    nginx) nginx -t -q; systemctl reload nginx ;;
    openlitespeed) systemctl restart lsws 2>/dev/null || systemctl restart lshttpd ;;
esac
echo "sites: $*"
