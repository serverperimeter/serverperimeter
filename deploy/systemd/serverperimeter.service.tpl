[Unit]
Description=ServerPerimeter, HAProxy security panel
After=network-online.target haproxy.service
Wants=network-online.target

[Service]
Type=simple
# Runs as root: it writes the HAProxy map files, uses the admin socket and reloads HAProxy after a config check.
WorkingDirectory=@DIR@
Environment=SERVERPERIMETER_HOME=@DIR@
Environment=SERVERPERIMETER_CONFIG=@CONFIG@
Environment=MALLOC_ARENA_MAX=2
ExecStart=@DIR@/serverperimeter
# It reports that its parts still answer; when they do not for two minutes, it is started again.
WatchdogSec=120
# a core dump would hold passwords and keys
LimitCORE=0
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
