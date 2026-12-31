    # ---------- 1. Log contract ----------
    # The panel reads one line per request in exactly this format; do not change it. Fields: visitor IP, country,
    # via (cf|direct), ASN, [time], frontend, status, bytes, ms, "METHOD host+uri", "user agent", header fingerprint,
    # action, "accept-language", connection IP, referrer host. Times are read as UTC: run HAProxy with TZ=UTC.
    # Connections that close without a request are logged too (scanner and slow-attack detection).
    no log
    log @SYSLOG@ local0 info
    no option dontlognull
    log-format "%[var(txn.cip)] %[var(txn.cc)] %[var(txn.via)] %[var(txn.asn)] [@TIME@] %ft %ST %B %Ta \"%HM %[var(txn.host)]%HU\" \"%[var(txn.ua)]\" %[var(txn.fp)] %[var(txn.act)] \"%[var(txn.al)]\" %ci %[var(txn.ref)]"

    # ---------- 2. Who is the visitor ----------
    # txn.cip: real visitor IP. Only Cloudflare addresses are trusted to name another IP (CF-Connecting-IP); if
    # another proxy or CDN stands in front of this server, put its addresses in @CF_IPS@
    # and make it send CF-Connecting-IP. txn.real is set when the visitor IP is known; no rule applies without it.
    # txn.cc / txn.asn: country and network owner. txn.host/ua/al/ref: values for the log line.
    acl gw_cf src -f @CF_IPS@
    http-request set-var(txn.cip) req.hdr(CF-Connecting-IP) if gw_cf { req.hdr(CF-Connecting-IP) -m found }
    http-request set-var(txn.cip) src unless { var(txn.cip) -m found }
    http-request set-var(txn.real) int(1) if !gw_cf
    http-request set-var(txn.real) int(1) if gw_cf { req.hdr(CF-Connecting-IP) -m found }
    http-request set-var(txn.via) str(cf) if gw_cf
    http-request set-var(txn.via) str(direct) unless gw_cf
    http-request set-var(txn.cc) req.hdr(CF-IPCountry) if gw_cf { req.hdr(CF-IPCountry) -m found }
    http-request set-var(txn.cc) var(txn.cip),map_ip(@GEOIP_MAP@,--) unless { var(txn.cc) -m found }
    http-request set-var(txn.asn) var(txn.cip),map_ip(@ASN_MAP@,-)
    # txn.pq: path and query. HTTP/2 and "GET http://host/..." requests carry the full address in `url`; without this
    # step they would slip past the URL rules.
    http-request set-var(txn.host) req.hdr(host),lower
    http-request set-var(txn.pq) url,regsub(^https?://[^/?]*/?,/,i)
    http-request set-var(txn.ua) req.fhdr(user-agent)
    http-request set-var(txn.al) req.fhdr(accept-language)
    http-request set-var(txn.ref) req.hdr(referer),field(3,/),lower
    # txn.fp: header fingerprint (hpm.lua)
    http-request lua.hpm_fp

    # ---------- 3. Decision ----------
    # X-Hpm-* headers are joined lookup keys (host:country, host+url ...). They are removed before the backend.
    # Allow layers set txn.wl, block layers set txn.act (the reason, also logged); the first match wins.
    # The panel rewrites the text between the BEGIN/END HPM-... lines (decision order, rate limit); keep the markers.
    http-request set-header X-Hpm-Hcc %[var(txn.host)]:%[var(txn.cc)]
    http-request set-header X-Hpm-U %[var(txn.host)]%[var(txn.pq)]
    # BEGIN HPM-DECISION @FRONTEND@ (ServerPerimeter → Karar sırası yeniden yazar; elle düzenlemeyin)
    http-request set-header X-Hpm-U2 %[var(txn.host)]%[var(txn.pq)]
    http-request set-header X-Hpm-HUA %[var(txn.host)]|%[var(txn.ua)]
    http-request set-header X-Hpm-UUA %[var(txn.host)]%[var(txn.pq)]|%[var(txn.ua)]
    http-request set-var(txn.bot) var(txn.ua),map_reg(@MAP_DIR@/bot_ua.map)
    http-request set-var(txn.bv) var(txn.cip),map_ip(@MAP_DIR@/bot_ver.map)
    http-request set-header X-Hpm-BH %[var(txn.bot)]|%[var(txn.host)]
    http-request set-header X-Hpm-BVH %[var(txn.bv)]|%[var(txn.host)]
    http-request set-header X-Hpm-BP %[var(txn.bot)]|%[var(txn.host)]%[var(txn.pq)]
    http-request set-var(txn.mode) str(mode),map(@MAP_DIR@/mode.map,normal)
    # All deny (kilit)
    http-request set-var(txn.act) str(lock) if { var(txn.mode) -m str deny } !{ var(txn.cip),map_ip(@MAP_DIR@/mode_allow.map) -m found }
    # All permit
    http-request set-var(txn.wl) int(1) if { var(txn.mode) -m str permit }
    # Whitelist
    http-request set-var(txn.wl) int(1) if { var(txn.cip),map_ip(@MAP_DIR@/wl.map) -m found }
    # Google (doğrulanmış)
    http-request set-var(txn.wl) int(1) if { var(txn.cip),map_ip(@MAP_DIR@/google_ok.map) -m found }
    # Sahte Google
    http-request set-var(txn.act) str(gfake) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.ua),map_reg(@MAP_DIR@/google_ua.map) -m found } !{ var(txn.cip),map_ip(@MAP_DIR@/google_ok.map) -m found }
    # İzinli botlar
    http-request set-var(txn.wl) int(1) if { var(txn.cip),map_ip(@MAP_DIR@/bot_allow.map) -m found }
    # Bot site izni
    http-request set-var(txn.wl) int(1) if { req.fhdr(X-Hpm-BVH),map(@MAP_DIR@/bot_host.map) -m str allow }
    # rDNS izin
    http-request set-var(txn.wl) int(1) if { var(txn.cip),map_ip(@MAP_DIR@/rdns_allow.map) -m found }
    # rDNS engel
    http-request set-var(txn.act) str(rdns) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cip),map_ip(@MAP_DIR@/rdns_deny.map) -m found }
    # IP / ağ banı
    http-request set-var(txn.act) str(ban) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cip),map_ip(@MAP_DIR@/ban.map) -m found }
    # AbuseIPDB
    http-request set-var(txn.act) str(abuse) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cip),map_ip(@MAP_DIR@/abuse.map) -m found }
    # Tehdit akışları
    http-request set-var(txn.act) str(feed) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cip),map_ip(@MAP_DIR@/feed.map) -m found }
    # Honeypot
    http-request set-var(txn.act) str(trap) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-U2),map_reg(@MAP_DIR@/trap.map) -m found }
    # Bot engeli
    http-request set-var(txn.act) str(bot) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.ua),map_reg(@MAP_DIR@/ua_deny.map) -m found }
    # Bot site / yol / sahte engeli
    http-request set-var(txn.act) str(bot) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-BH),map(@MAP_DIR@/bot_host.map) -m str deny }
    http-request set-var(txn.act) str(bot) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-BP),map_reg(@MAP_DIR@/bot_path.map) -m found }
    http-request set-var(txn.act) str(bot) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.bot) -m found } { var(txn.cip),map_ip(@MAP_DIR@/bot_fake.map) -m str deny }
    # User-Agent kuralı
    http-request set-var(txn.act) str(ua) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.ua),map_reg(@MAP_DIR@/ua_rule_deny.map) -m found }
    http-request set-var(txn.act) str(ua) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-HUA),map_reg(@MAP_DIR@/ua_host_deny.map) -m found }
    http-request set-var(txn.act) str(ua) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-UUA),map_reg(@MAP_DIR@/ua_path_deny.map) -m found }
    http-request set-var(txn.act) str(uatp) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-UUA),map_reg(@MAP_DIR@/ua_tp.map) -m found }
    # Parmak izi banı
    http-request set-var(txn.act) str(fp) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.fp),map(@MAP_DIR@/fp_ban.map) -m found }
    # ASN banı
    http-request set-var(txn.act) str(asn) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.asn),map(@MAP_DIR@/asn_ban.map) -m found }
    # Ülke banı
    http-request set-var(txn.act) str(cc) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cc),map(@MAP_DIR@/cc_ban.map) -m found }
    http-request set-var(txn.act) str(cc) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-Hcc),map(@MAP_DIR@/cc_host_ban.map) -m found }
    # URL kalıbı banı
    http-request set-var(txn.act) str(url) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-U),map_reg(@MAP_DIR@/url_deny.map) -m found }
    http-request del-header X-Hpm-U2
    # END HPM-DECISION @FRONTEND@
    # BEGIN HPM-RATELIMIT @FRONTEND@ (ServerPerimeter yeniden yazar)
    # END HPM-RATELIMIT @FRONTEND@

    # ---------- 4. Per-bot limits ----------
    # txn.brl: requests per minute, txn.uaq: requests per day. These use the sc1 and sc2 counters (the rate limit
    # block uses sc0); rules of your own must not track the same counters in this frontend.
    http-request set-var(txn.brl) var(txn.bot),map_str_int(@MAP_DIR@/bot_rl.map) if { var(txn.bot) -m found }
    http-request set-header X-Hpm-BRL %[var(txn.bot)]
    http-request set-header X-Hpm-BRL %[var(txn.bot)]|%[var(txn.host)] if { var(txn.bot),map(@MAP_DIR@/bot_rl_site.map) -m found }
    http-request track-sc1 req.fhdr(X-Hpm-BRL) table st_bot if { var(txn.brl) -m found } { var(txn.real) -m found } !{ var(txn.wl) -m found }
    http-request set-var(txn.uaq) var(txn.bot),map_str_int(@MAP_DIR@/ua_quota.map) if { var(txn.bot) -m found }
    http-request track-sc2 req.fhdr(X-Hpm-BRL) table st_uaq if { var(txn.uaq) -m found } { var(txn.real) -m found } !{ var(txn.wl) -m found }
    http-request set-var(txn.act) str(rl) if { var(txn.uaq) -m found } { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { sc2_http_req_cnt(st_uaq),sub(txn.uaq) -m int gt 0 }
    http-request set-var(txn.act) str(rl) if { var(txn.brl) -m found } { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { sc1_http_req_rate(st_bot),sub(txn.brl) -m int gt 0 }
    http-request del-header X-Hpm-BRL

    # ---------- 5. Challenge ----------
    # txn.chal marks visitors who must solve the proof-of-work page; a valid hpm_c cookie lets them pass.
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cip),map_ip(@MAP_DIR@/chal_ip.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.asn),map(@MAP_DIR@/chal_asn.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.cc),map(@MAP_DIR@/chal_cc.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-U),map_reg(@MAP_DIR@/chal_url.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.ua),map_reg(@MAP_DIR@/ua_chal.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-HUA),map_reg(@MAP_DIR@/ua_host_chal.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-UUA),map_reg(@MAP_DIR@/ua_path_chal.map) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.ua),map_reg(@MAP_DIR@/bot_chal.map) -m found } !{ var(txn.bv) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { req.fhdr(X-Hpm-BH),map(@MAP_DIR@/bot_host.map) -m str chal } !{ var(txn.bv) -m found }
    http-request set-var(txn.chal) int(1) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } { var(txn.bot) -m found } { var(txn.cip),map_ip(@MAP_DIR@/bot_fake.map) -m str chal }
    http-request del-header X-Hpm-HUA
    http-request del-header X-Hpm-UUA
    http-request del-header X-Hpm-BH
    http-request del-header X-Hpm-BVH
    http-request del-header X-Hpm-BP
    http-request set-var(txn.act) str(chal-ok) if { var(txn.chal) -m found } { req.cook(hpm_c),map(@MAP_DIR@/chal_ok.map) -m found }
    http-request set-var(txn.act) str(chal) if { var(txn.chal) -m found } !{ var(txn.act) -m found } !{ path_beg /__hpm/ }
    http-request del-header X-Hpm-Hcc
    http-request del-header X-Hpm-U

    # ---------- 6. Action ----------
    http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.brl) -m found }
    http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.uaq) -m found }
    http-request tarpit deny_status 403 if { var(txn.act) -m str uatp }
    http-request deny deny_status 429 if { var(txn.act) -m str rl } { var(txn.urlr) -m found }
    http-request deny deny_status 403 if { var(txn.act) -m str ban abuse feed trap bot ua fp asn cc url rl lock rdns gfake }
    http-request use-service lua.hpm_challenge if { var(txn.act) -m str chal }

    # ---------- 7. To the backend ----------
    # X-Forwarded-For and X-Real-IP are overwritten with the real visitor IP, so visitors cannot fake it (OpenLiteSpeed and
    # many applications believe either). /__hpm/ is the challenge verification and trap path, answered by the panel.
    http-request set-header X-Forwarded-For %[var(txn.cip)]
    http-request set-header X-Real-IP %[var(txn.cip)]
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
    http-request del-header CF-Connecting-IP unless gw_cf
    # rules of your own below (redirects, passwords) must not catch the challenge verification
    http-request allow if { path_beg /__hpm/ }
    use_backend be_hpm if { path_beg /__hpm/ }
