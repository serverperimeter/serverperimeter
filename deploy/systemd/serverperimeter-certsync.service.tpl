[Unit]
Description=Copies renewed TLS certificates of the sites to HAProxy

[Service]
Type=oneshot
Environment=SERVERPERIMETER_HOME=@DIR@
Environment=SERVERPERIMETER_CONFIG=@CONFIG@
ExecStart=@DIR@/serverperimeter certsync
