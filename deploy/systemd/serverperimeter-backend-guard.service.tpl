[Unit]
Description=Closes the web server ports behind HAProxy (@PORTS@) to other machines
After=network-online.target
Before=haproxy.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for t in iptables ip6tables; do $$t -C INPUT @RULE@ 2>/dev/null || $$t -I INPUT @RULE@; done'
ExecStop=/bin/sh -c 'for t in iptables ip6tables; do $$t -D INPUT @RULE@; done; true'

[Install]
WantedBy=multi-user.target
