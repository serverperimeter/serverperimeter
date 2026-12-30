#!/bin/bash
# firewall.sh: turns on the firewall of the distribution with SSH, HTTP and HTTPS open, as a careful admin has it.
# The panel port is left closed on purpose: opening it is the job of `install.sh --open-firewall`.
set -euo pipefail
. /etc/os-release
case $ID in
    debian|ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        command -v ufw >/dev/null || { apt-get update -q >/dev/null; apt-get install -y -q ufw >/dev/null; }
        ufw allow 22/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null
        ufw --force enable >/dev/null
        echo "ufw: $(ufw status | sed -n 1p)" ;;
    *)
        command -v firewall-cmd >/dev/null || dnf install -y -q firewalld >/dev/null
        systemctl enable --now firewalld >/dev/null 2>&1
        firewall-cmd -q --permanent --add-service=ssh --add-service=http --add-service=https
        firewall-cmd -q --reload
        echo "firewalld: $(firewall-cmd --list-services)" ;;
esac
