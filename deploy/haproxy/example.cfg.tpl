# Complete configuration for a server where HAProxy stands in front of the web server. Replace any values in <angle brackets>.
# To add the panel to an existing haproxy.cfg, use the separate snippet files or `install.sh --apply-haproxy`.
global
    maxconn 20000
    user @USER@
    group @GROUP@
    tune.ssl.default-dh-param 2048
    ssl-default-bind-options no-sslv3 no-tlsv10 no-tlsv11
{{GLOBAL}}

defaults
    mode http
    option http-keep-alive
    timeout connect 5s
    timeout client 120s
    timeout server 300s
    timeout http-request 15s
    timeout tunnel 1h

# The panel's rate limit screen expects frontends with these names.
frontend fe_http
    bind 0.0.0.0:80
    bind :::80 v6only
{{RULES fe_http}}
    default_backend be_http

# {{TLS}}
# Certificates: @CERT_DIR@ is written by `serverperimeter certsync`. crt-list.txt says which one belongs to which host name;
# 00-default.pem answers for every other name.
frontend fe_https
    bind 0.0.0.0:443 ssl crt @CERT_DIR@/00-default.pem crt-list @CERT_DIR@/crt-list.txt alpn http/1.1
    bind :::443 v6only ssl crt @CERT_DIR@/00-default.pem crt-list @CERT_DIR@/crt-list.txt alpn http/1.1
{{RULES fe_https}}
    default_backend be_https

# The web server keeps its own TLS sites, so applications still see an https request. The connection stays on this server.
backend be_https
    server web @BACKEND_HTTPS@
    # HTTP/3 goes past HAProxy and is not reachable any more; browsers must not be sent there
    http-response del-header Alt-Svc
# {{/TLS}}

backend be_http
    server web @BACKEND_HTTP@

{{BACKENDS}}
