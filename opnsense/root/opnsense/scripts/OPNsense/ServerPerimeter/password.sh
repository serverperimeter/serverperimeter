#!/bin/sh
# A new password for the panel's administrator, printed once. The administrator is created when there is none.
PANEL=/usr/local/serverperimeter/serverperimeter
mkdir -p /var/db/serverperimeter && chmod 700 /var/db/serverperimeter
if [ -z "$($PANEL user list)" ]; then
    exec $PANEL user add admin --role admin </dev/null
fi
exec $PANEL user passwd "${1:-admin}" </dev/null
