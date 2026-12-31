#!/bin/sh
# Before the panel starts: its folders and the files HAProxy reads. Country and network data is fetched once in the
# background, later by the cron job "Update the country and network data of ServerPerimeter".
PANEL=/usr/local/serverperimeter/serverperimeter
ETC=/usr/local/etc/serverperimeter

mkdir -p $ETC/maps
install -d -m 700 /var/db/serverperimeter
$PANEL snippet files || exit 1
if [ ! -s $ETC/geoip.map ]; then
    /usr/sbin/daemon -f -p /var/run/serverperimeter-geoip.pid $PANEL geoip 2>/dev/null
fi
exit 0
