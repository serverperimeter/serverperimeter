#!/bin/bash
# cpanel-install.sh <fqdn>: installs cPanel & WHM the way its documentation asks for it. Runs detached; the result is
# /root/cpanel-install.rc (exit status) and /root/cpanel-install.log. Takes 30 to 60 minutes.
set -u
FQDN=$1
hostnamectl set-hostname "$FQDN"
# the cPanel installer refuses to run with SELinux enforcing
setenforce 0 2>/dev/null
sed -i 's/^SELINUX=.*/SELINUX=disabled/' /etc/selinux/config
systemctl disable --now firewalld 2>/dev/null
dnf -y -q install perl curl tar >/dev/null 2>&1
cd /home
curl -fsSL -o latest https://securedownloads.cpanel.net/latest || { echo 90 >/root/cpanel-install.rc; exit 90; }
nohup setsid sh -c 'sh latest >/root/cpanel-install.log 2>&1; echo $? >/root/cpanel-install.rc' >/dev/null 2>&1 &
echo started
