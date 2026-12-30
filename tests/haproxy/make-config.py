#!/usr/bin/env python3
"""A self-contained HAProxy test configuration, made by the program itself from deploy/haproxy.

`serverperimeter snippet` writes the frontend rules, backends, Lua file and maps as on a customer's server, for a directory of
its own. Added here are the blocks the panel writes when an administrator switches the features on: the general rate limit
(rs/src/ratelimit.rs) and the URL protection (rs/src/urlguard.rs). The maps get small made-up lists.

Two files are written to --out:
  haproxy.cfg  runnable: 127.0.0.1 on high ports, a throw-away certificate, dummy web servers, a log port of the test
  check.cfg    for `haproxy -c` only: the bind lines a customer has. With --maps DIR its maps are copies of the *.map
               files there (a server's /etc/haproxy/hpm), so that every real regular expression is compiled

Needs the built program: cargo build --release --manifest-path rs/Cargo.toml, or SP_BINARY=FILE. The output may contain
real rule data, so it belongs in /opt/gw-haproxy-test/run, never in the repository.
"""
import argparse
import glob
import os
import re
import shutil
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROGRAM = os.environ.get("SP_BINARY") or os.path.join(REPO, "rs", "target", "release", "serverperimeter")
SYSTEM = "/usr/sbin/haproxy"

PORTS = {"http": 28080, "https": 28443, "h2": 28444, "web": 28090, "webs": 28091, "hpm": 28070, "log": 28514}

# Requests sent from 127.0.0.2 count as "from Cloudflare", so CF-Connecting-IP can carry any visitor address.
CF_SRC = "127.0.0.2"
BOT = "CompatBot"

SYNTH = {
    "ban": ["198.51.100.10 id1", "203.0.113.0/25 id2", "2001:db8:bad::/48 id3", "198.51.100.11 id4"],
    "wl": ["198.51.100.11 id5", "198.51.100.120 id6"],
    "abuse": ["198.51.100.12 100"],
    "feed": ["198.51.100.13 test_feed"],
    "rdns_deny": ["198.51.100.14 r1"],
    "asn_ban": ["AS64500 id7"],
    "chal_asn": ["AS64501 id8"],
    "cc_ban": ["XA id9"],
    "chal_cc": ["XB id10"],
    "cc_host_ban": ["cc.test:XC id11"],
    "chal_ip": ["198.51.100.20 id12", "203.0.113.128/25 id13"],
    "chal_ok": ["tok-Compat_1 1999999999"],
    "chal_url": [r"^chal\.test/list\?.*page=\d{3} id14"],
    "url_deny": [r"^url\.test/search\?.*kategori=[^&]*%2C id15"],
    "google_ua": ["(?i)Googlebot g1"],
    "trap": [r"^trap\.test/\.env(?:\?|$) t1"],
    "ua_deny": ["(?i)BadCompatBot b1"],
    "ua_rule_deny": [r"^(?i:.*?Compat\x20\(rule;\x20deny\)) r1"],
    "ua_host_deny": [r"^ua\.test\|(?i:.*?hostdeny) r2"],
    "ua_path_deny": [r"^ua\.test/private[^|]*\|(?i:.*?pathdeny) r3"],
    "ua_tp": [r"^ua\.test/slow[^|]*\|(?i:.*?tarpit) r4"],
    "ua_chal": ["(?i)UaChallenge r5"],
    "ua_host_chal": [r"^ua\.test\|(?i:.*?hostchal) r6"],
    "ua_path_chal": [r"^ua\.test/pc[^|]*\|(?i:.*?pathchal) r7"],
    "bot_ua": ["(?i)%s compatbot" % BOT, "(?i)QuotaCompat quotabot"],
    "bot_rl": ["compatbot 3"],
    "bot_rl_site": ["compatbot 1"],
    "ua_quota": ["quotabot 3"],
    "bot_host": ["compatbot|botdeny.test deny", "compatbot|botchal.test chal"],
    "bot_path": [r"^compatbot\|botpath\.test/no p1"],
    "bot_fake": ["198.51.100.40 deny"],
    "url_rl": [r"^rl\.test/ara(?:\?|$) u901", r"^rl\.test/zero u902", r"^rl\.test/chal u903"],
    "url_rlw": ["u901 60", "u902 0", "u903 60"],
    "url_rln": ["u901 2", "u902 0", "u903 1"],
    "url_rla": ["u901 rl", "u902 rl", "u903 chal"],
    "url_rls": ["u901 ip", "u902 all", "u903 fp"],
}
GEO = ["198.51.100.0/25 TR", "198.51.100.128/26 XA", "198.51.100.192/26 XB", "203.0.113.0/24 DE", "2001:db8::/32 NL"]
ASN = ["198.51.100.0/26 AS64496", "198.51.100.64/27 AS64500", "198.51.100.96/29 AS64501", "2001:db8::/32 AS64499"]


def program(out, *args):
    """Runs the program with every path of HAProxy's configuration in `out`."""
    env = dict(os.environ, SERVERPERIMETER_HOME=REPO, SERVERPERIMETER_CONFIG=out + "/no-config.json", SP_DATA_DIR=out, SP_MAP_DIR=out + "/hpm",
               SP_GEOIP_MAP=out + "/geoip.map", SP_ASN_MAP=out + "/asn.map", SP_ASN_NAMES=out + "/asn_names.tsv", SP_CF_FILE=out + "/cf_ips.txt",
               SP_HAPROXY_CFG=out + "/haproxy.cfg", SP_HAPROXY_CERTS=out + "/certs", SP_STATS_SOCK=out + "/stats.sock", SP_CHALLENGE_PORT=str(PORTS["hpm"]))
    if not os.path.exists(PROGRAM):
        raise SystemExit("%s is missing: cargo build --release --manifest-path rs/Cargo.toml, or set SP_BINARY" % PROGRAM)
    subprocess.run([PROGRAM] + list(args), check=True, env=env, stdout=subprocess.DEVNULL)


def between(text, begin, end, body):
    """Puts `body` between the marker lines; every pair of them must be there once."""
    new, n = re.subn(r"(?m)^([ \t]*%s\b[^\n]*\n)(?:.*\n)*?([ \t]*%s\b)" % (re.escape(begin), re.escape(end)), lambda m: m.group(1) + body + m.group(2), text)
    if n != 1:
        raise SystemExit("%d blocks %r in the program's configuration" % (n, begin))
    return new


def rate_limit(maps):
    who = "{ var(txn.real) -m found } !{ var(txn.wl) -m found }"
    return """    http-request track-sc0 var(txn.cip) table st_ip if %s !{ var(txn.cip),map_ip(%s/rl_exempt.map) -m found }
    http-request sc-inc-gpc0(0) if %s { sc0_http_req_rate gt 25 }
    http-request set-var(txn.act) str(rl) if %s !{ var(txn.act) -m found } { sc0_get_gpc0 gt 0 }
""" % (who, maps, who, who)


def url_guard(maps):
    lines = """set-var(txn.urlr) req.fhdr(X-Hpm-U),map_reg(@/url_rl.map) if { var(txn.real) -m found } !{ var(txn.wl) -m found } !{ var(txn.act) -m found } !{ var(txn.uaq) -m found }
set-var(txn.urlw) var(txn.urlr),map_str_int(@/url_rlw.map) if { var(txn.urlr) -m found }
set-var(txn.urln) var(txn.urlr),map_str_int(@/url_rln.map) if { var(txn.urlr) -m found }
set-header X-Hpm-URK %[var(txn.urlr)]|%[var(txn.cip)] if { var(txn.urlr) -m found }
set-header X-Hpm-URK %[var(txn.urlr)]|%[var(txn.fp)] if { var(txn.urlr),map(@/url_rls.map) -m str fp }
set-header X-Hpm-URK %[var(txn.urlr)] if { var(txn.urlr),map(@/url_rls.map) -m str all }
track-sc2 req.fhdr(X-Hpm-URK) table st_url_60 if { var(txn.urlw) -m int eq 60 }
set-var(txn.urlx) int(1) if { var(txn.urlr) -m found } { var(txn.urlw) -m int eq 0 }
set-var(txn.urlx) int(1) if { var(txn.urlw) -m int gt 0 } { sc2_http_req_rate,sub(txn.urln) -m int gt 0 }
set-var(txn.act) str(rl) if { var(txn.urlx) -m found } !{ var(txn.act) -m found } { var(txn.urlr),map(@/url_rla.map) -m str rl }
set-var(txn.chal) int(1) if { var(txn.urlx) -m found } !{ var(txn.act) -m found } { var(txn.urlr),map(@/url_rla.map) -m str chal }
del-header X-Hpm-URK"""
    return "".join("    http-request %s\n" % ln for ln in lines.replace("@", maps).splitlines())


URL_TABLE = "\nbackend st_url_60\n    stick-table type string len 80 size 500k expire 70s store http_req_rate(60s)\n"


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def lua_tune(text, binary):
    """The program asks the installed HAProxy for its version; here the tested one counts (3.1 and newer want this line)."""
    line = "    tune.lua.bool-sample-conversion normal\n"
    said = subprocess.run([binary, "-v"], stdout=subprocess.PIPE, universal_newlines=True).stdout
    version = tuple(int(x) for x in re.search(r"version (\d+)\.(\d+)", said).groups())
    text = text.replace(line, "")
    return re.sub(r"(?m)^(?=[ \t]*lua-load )", lambda m: line, text) if version >= (3, 1) else text


def build(out, binary=SYSTEM, maps=None):
    p = PORTS
    out = os.path.abspath(out)
    if out.startswith("/etc/"):
        raise SystemExit("refusing to write under /etc")
    for d in ("hpm", "hpm-real", "parts"):
        shutil.rmtree(os.path.join(out, d), ignore_errors=True)
    for f in ("hpm.lua", "geoip.map", "asn.map", "asn_names.tsv", "cf_ips.txt"):
        if os.path.exists(os.path.join(out, f)):
            os.unlink(os.path.join(out, f))
    crt_dir = os.path.join(out, "certs")
    os.makedirs(crt_dir, exist_ok=True)
    os.chmod(out, 0o755)
    pem = os.path.join(crt_dir, "00-default.pem")
    if not os.path.exists(pem):
        key, crt = os.path.join(out, "k.pem"), os.path.join(out, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=compat.test", "-keyout", key, "-out", crt],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _write(pem, _read(crt) + _read(key))
        os.unlink(key)
        os.unlink(crt)
    _write(os.path.join(crt_dir, "crt-list.txt"), pem + " compat.test\n")

    program(out, "snippet", "files")
    program(out, "snippet", "render", out + "/parts")
    map_dir = os.path.join(out, "hpm")
    unknown = [n for n in SYNTH if not os.path.exists(os.path.join(map_dir, n + ".map"))]
    if unknown:
        raise SystemExit("maps the program does not make: " + ", ".join(unknown))
    for name, lines in SYNTH.items():
        _write(os.path.join(map_dir, name + ".map"), "".join(ln + "\n" for ln in lines))
    _write(os.path.join(out, "geoip.map"), "\n".join(GEO) + "\n")
    _write(os.path.join(out, "asn.map"), "\n".join(ASN) + "\n")
    _write(os.path.join(out, "cf_ips.txt"), CF_SRC + "/32\n")

    # the example configuration, filled in with this test's servers instead of what runs on this machine
    text = _read(os.path.join(REPO, "deploy", "haproxy", "example.cfg.tpl"))
    text = re.sub(r"(?m)^(    (user|group) @.*|# \{\{/?TLS\}\})\n", "", text)
    for name, value in (("{{GLOBAL}}", _read(out + "/parts/1-global.cfg")), ("{{BACKENDS}}", _read(out + "/parts/3-backends.cfg")),
                        ("{{RULES fe_http}}", _read(out + "/parts/2-frontend-fe_http.cfg")), ("{{RULES fe_https}}", _read(out + "/parts/2-frontend-fe_https.cfg")),
                        ("@CERT_DIR@", crt_dir), ("@BACKEND_HTTP@", "127.0.0.1:%d" % p["web"]), ("@BACKEND_HTTPS@", "127.0.0.1:%d ssl verify none sni ssl_fc_sni" % p["webs"])):
        if name not in text:
            raise SystemExit("deploy/haproxy/example.cfg.tpl has no %s" % name)
        text = text.replace(name, value.rstrip("\n"))
    left = re.search(r"@[A-Z_]+@|\{\{.*", text)
    if left:
        raise SystemExit("not filled in: " + left.group(0))
    text = lua_tune(text, binary)
    for fe in ("fe_http", "fe_https"):
        text = between(text, "# BEGIN HPM-RATELIMIT " + fe, "# END HPM-RATELIMIT " + fe, rate_limit(map_dir))
    before = "    http-request del-header X-Hpm-BRL\n"
    if text.count(before) != 2:
        raise SystemExit("the place of the URL protection is not in both frontends")
    text = text.replace(before, url_guard(map_dir) + before) + URL_TABLE

    check = text
    if maps:
        real = os.path.join(out, "hpm-real")
        shutil.copytree(map_dir, real)
        for path in glob.glob(os.path.join(maps, "*.map")):
            shutil.copy(path, real)
        check = text.replace(map_dir + "/", real + "/")
    _write(os.path.join(out, "check.cfg"), check)

    text = re.sub(r"(?m)^    bind :::.*\n", "", text)
    text = re.sub(r"(?m)^    bind 0\.0\.0\.0:80$", "    bind 127.0.0.1:%d" % p["http"], text)
    text = re.sub(r"(?m)^    bind 0\.0\.0\.0:443 (.*)$", lambda m: "    bind 127.0.0.1:%d %s\n    bind 127.0.0.1:%d %s" % (p["https"], m.group(1), p["h2"], m.group(1).replace("alpn http/1.1", "alpn h2,http/1.1")), text)
    text = re.sub(r"(?m)^(    log) \S+ (local0 info)$", r"\1 127.0.0.1:%d \2" % p["log"], text)
    text = text.replace("    maxconn 20000\n", "    maxconn 2000\n").replace("    timeout http-request 15s\n", "    timeout http-request 2s\n    timeout tarpit 1s\n")
    binds = re.findall(r"(?m)^\s*bind\s+(\S+)", text)
    if binds != ["127.0.0.1:%d" % p[k] for k in ("http", "https", "h2")] or text.count("log 127.0.0.1:%d " % p["log"]) != 2 or "timeout tarpit 1s" not in text:
        raise SystemExit("the example configuration has changed; binds here: %s" % binds)
    outside = re.search(r"(?m)^[^#\n]*(/etc/haproxy|/var/lib/haproxy)", text)
    if outside:
        raise SystemExit("a path of this machine is left: " + outside.group(0))
    return {"cfg": _write(os.path.join(out, "haproxy.cfg"), text), "check": os.path.join(out, "check.cfg"),
            "sock": os.path.join(out, "stats.sock"), "maps": map_dir, "pem": pem, "ports": p}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True)
    ap.add_argument("--maps", help="directory with the maps of a server, for check.cfg")
    ap.add_argument("--haproxy", default=SYSTEM, help="the HAProxy the configuration is for (default %(default)s)")
    a = ap.parse_args()
    for k, v in build(a.out, a.haproxy, a.maps).items():
        print(k, v)
