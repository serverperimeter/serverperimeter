# Challenge verification and trap links (/__hpm/*): the panel answers on the loopback interface only.
backend be_hpm
    mode http
    timeout connect 5s
    timeout server 30s
    server hpm 127.0.0.1:@CHALLENGE_PORT@

# Counters. st_ip belongs to the general rate limit; the panel rewrites it between the markers.
# BEGIN HPM-RATELIMIT-TABLE (ServerPerimeter yeniden yazar)
backend st_ip
    stick-table type string len 40 size 1m expire 10m store http_req_rate(60s),gpc0
# END HPM-RATELIMIT-TABLE

# st_bot: per-bot requests per minute. st_uaq: per-bot daily quota.
backend st_bot
    stick-table type string len 128 size 20k expire 5m store http_req_rate(60s)

backend st_uaq
    stick-table type string len 128 size 20k expire 24h store http_req_cnt
