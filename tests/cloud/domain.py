#!/usr/bin/env python3
"""Real host names for a test server that already passed `check.py main`: one with plain DNS, one behind Cloudflare.

    domain.py up <name>        DNS records, one Let's Encrypt certificate (DNS-01, issued on this machine), two sites
                               on the server, then the checks
    domain.py down [name]      delete the DNS records made here (all, or those of one server)
    domain.py list             the records made here

Names: gwt-<short>-d.<zone> (DNS only) and gwt-<short>-p.<zone> (proxied); <short> is the middle of the server's
name. Only records whose name starts with gwt- are ever created or deleted. The Cloudflare token is read from
$SP_CF_TOKEN_FILE (default /root/.gw-cf-token) and stays on this machine.
"""
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check as cloud  # noqa: E402

ZONE = os.environ["SP_CF_ZONE"]
STATE = cloud.STATE
ACME = os.path.join(STATE, "acme")
Failed = cloud.Failed


def token():
    with open(os.environ.get("SP_CF_TOKEN_FILE", "/root/.gw-cf-token")) as f:
        return f.read().strip()


def cf(method, path, body=None):
    req = urllib.request.Request("https://api.cloudflare.com/client/v4" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token(), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)["result"]
    except urllib.error.HTTPError as e:
        raise SystemExit("Cloudflare %s %s: %d %s" % (method, path, e.code, e.read().decode("utf-8", "replace")[:300]))


def zone_id():
    return cf("GET", "/zones?name=" + ZONE)[0]["id"]


def records(zid, short=None):
    pre = "gwt-%s-" % short if short else "gwt-"
    return [r for r in cf("GET", "/zones/%s/dns_records?per_page=500" % zid) if r["name"].startswith(pre)]


def short_of(name):
    return name.split("-")[1]


def names(name):
    s = short_of(name)
    return "gwt-%s-d.%s" % (s, ZONE), "gwt-%s-p.%s" % (s, ZONE)


def fetch(host, dst=None, path="/", headers=None, verify=True, timeout=20):
    """GET https://host/ ; dst: connect to this address instead of the one DNS gives. Returns (status, body, issuer)."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    s = ctx.wrap_socket(socket.create_connection((dst or host, 443), timeout), server_hostname=host)
    try:
        cert = s.getpeercert() or {}
        issuer = " ".join(v for rdn in cert.get("issuer", ()) for k, v in rdn if k in ("organizationName", "commonName"))
        c = http.client.HTTPConnection(host, timeout=timeout)
        c.sock = s
        c.request("GET", path, headers=dict({"User-Agent": "gw-harness/1.0", "Connection": "close"}, **(headers or {})))
        r = c.getresponse()
        return r.status, r.read().decode("utf-8", "replace"), issuer
    finally:
        s.close()


class Domain(cloud.Run):
    def __init__(self, name):
        out = os.path.join(HERE, "results", name)
        super().__init__(name, out)
        with open(self.state_file) as f:
            st = json.load(f)
        self.password = st["password"]
        self.d, self.p = names(name)
        self.checks = []

    def dns(self):
        zid = zone_id()
        have = {r["name"] for r in records(zid, short_of(self.inst))}
        for n, proxied in ((self.d, False), (self.p, True)):
            if n not in have:
                cf("POST", "/zones/%s/dns_records" % zid, {"type": "A", "name": n, "content": self.host["ip"], "ttl": 60 if not proxied else 1,
                                                          "proxied": proxied, "comment": "gw-test, safe to delete"})
        return "%s (DNS only), %s (proxied)" % (self.d, self.p)

    def certificate(self):
        live = os.path.join(ACME, self.d + "_ecc")
        if not os.path.exists(os.path.join(live, "fullchain.cer")):
            os.makedirs(ACME, mode=0o700, exist_ok=True)
            env = dict(os.environ, CF_Token=token(), CF_Zone_ID=zone_id())
            # --config-home keeps account and certificates apart from the ones this machine already has in ~/.acme.sh
            r = subprocess.run(["/root/.acme.sh/acme.sh", "--config-home", ACME, "--server", "letsencrypt", "--issue", "--dns", "dns_cf",
                                "-d", self.d, "-d", self.p, "--accountemail", "gw-test@" + ZONE],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=600)
            with open(os.path.join(self.out, "acme.log"), "w") as f:
                f.write(r.stdout.replace(token(), "<token>"))
            if not os.path.exists(os.path.join(live, "fullchain.cer")):
                raise Failed("acme.sh: %s" % r.stdout.strip()[-400:].replace(token(), "<token>"))
        dst = "/etc/letsencrypt/live/%s" % self.d
        self.must("mkdir -p %s" % dst, "mkdir")
        for src, name in (("fullchain.cer", "fullchain.pem"), (self.d + ".key", "privkey.pem")):
            subprocess.check_call([os.path.join(HERE, "ssh.sh"), "--put", self.inst, os.path.join(live, src), "%s/%s" % (dst, name)])
        return "Let's Encrypt, DNS-01, for both names"

    def site(self):
        subprocess.check_call("tar -C %s -czf - guest | %s %s 'tar -C /gw -xzf -'" % (HERE, os.path.join(HERE, "ssh.sh"), self.inst), shell=True)
        rc, out = self.sh("bash /gw/guest/domain-site.sh %s %s %s %s" % (self.web, self.d, self.d, self.p))
        if rc:
            raise Failed(out.strip()[-500:])
        return out.strip().splitlines()[-1]

    def certsync(self):
        rc, out = self.sh("systemctl start serverperimeter-certsync.service; systemctl is-failed serverperimeter-certsync.service; "
                          "grep -l -- \"$(sed -n 2p /etc/letsencrypt/live/%s/fullchain.pem)\" /etc/haproxy/certs/* 2>/dev/null | head -n 3" % self.d)
        if "/etc/haproxy/certs/" not in out:
            raise Failed("the certificate is not in /etc/haproxy/certs: %s" % out.strip()[-300:])
        return out.strip().splitlines()[-1]

    def direct(self):
        end = time.time() + 60
        while True:
            try:
                status, body, issuer = fetch(self.d, dst=self.host["ip"])
                break
            except (ssl.SSLError, OSError) as e:       # HAProxy picks the new certificate up with the reload certsync asked for
                if time.time() > end:
                    raise Failed("%s: %s" % (type(e).__name__, e))
                time.sleep(3)
        if status != 200 or "content-b-4711" not in body or "Let's Encrypt" not in issuer:
            raise Failed("status %d, issuer %s, body %s" % (status, issuer, body[:80]))
        return "verified certificate of %s" % issuer

    def resolves(self):
        end = time.time() + 150
        while time.time() < end:
            try:
                a = sorted({x[4][0] for x in socket.getaddrinfo(self.d, 443, socket.AF_INET)})
                b = sorted({x[4][0] for x in socket.getaddrinfo(self.p, 443, socket.AF_INET)})
                if a == [self.host["ip"]] and b and self.host["ip"] not in b:
                    return "%s -> %s; %s -> Cloudflare (%s)" % (self.d, a[0], self.p, b[0])
            except socket.gaierror:
                pass
            time.sleep(5)
        raise Failed("the names do not resolve as created within 150 s")

    def through_cf(self):
        end = time.time() + 90
        while True:
            status, body, issuer = fetch(self.p)
            if status == 200 and "content-b-4711" in body:
                return "200 through Cloudflare"
            if time.time() > end:
                raise Failed("status %d, body %s" % (status, " ".join(body.split())[:160]))
            time.sleep(5)

    def seen(self, host):
        s = self.api("GET", "/api/stats?m=5")
        return sorted(r["ip"] for r in s["ips"] if host in r["hosts"])

    def real_address_cf(self):
        mark = "via-cloudflare-%d" % time.time()
        fetch(self.p, path="/?" + mark)
        # The request log is what the panel reads: "<visitor> <country> <cf|direct> ...". /api/stats names only the three
        # busiest sites of an address, so it cannot be asked about one request.
        line = ""
        for _ in range(30):
            rc, line = self.sh("grep -F '%s' /var/log/haproxy.log | tail -n 1" % mark)
            if line.strip():
                break
            time.sleep(0.5)
        m = cloud.base.re.search(r"haproxy\[\d+\]: (\S+) \S+ (\S+) ", line)
        if not m or m.group(1) != cloud.base.CLIENT or m.group(2) != "cf":
            raise Failed("request log: %s" % (line.strip()[:200] or "no line"))
        # a name in a new certificate is public within seconds, so strangers show up too; none of them may be Cloudflare itself
        import ipaddress
        with open(os.path.join(HERE, "..", "..", "deploy", "haproxy", "cf_ips.txt")) as f:
            nets = [ipaddress.ip_network(ln.strip()) for ln in f if ln.strip() and not ln.startswith("#")]
        ips = self.seen(self.p)
        edge = [ip for ip in ips if any(ipaddress.ip_address(ip) in n for n in nets if n.version == ipaddress.ip_address(ip).version)]
        if edge:
            raise Failed("the panel lists Cloudflare's own addresses as visitors of %s: %s" % (self.p, edge))
        log = {"apache": "/var/log/apache2/%s.log /var/log/httpd/%s.log", "nginx": "/var/log/nginx/%s.log", "openlitespeed": "/var/log/ols-%s.log"}[self.web]
        log = log.replace("%s", self.p)
        line = ""
        for _ in range(24):
            rc, line = self.sh("cat %s 2>/dev/null | grep -F '%s' | tail -n 1" % (log, mark))
            if line.strip():
                break
            time.sleep(0.5)
        if not line.lstrip('"').startswith(cloud.base.CLIENT + " "):
            raise Failed("web server log: %s" % (line.strip()[:200] or "no line"))
        return "panel and web server log show %s" % cloud.base.CLIENT

    def forged_cf(self):
        """A request that does not come from Cloudflare must not be able to name its own address."""
        fetch(self.p, dst=self.host["ip"], path="/?forged-direct", headers={"CF-Connecting-IP": "192.0.2.66"})
        time.sleep(2)
        s = self.api("GET", "/api/stats?m=5")
        if any(r["ip"] == "192.0.2.66" for r in s["ips"]):
            raise Failed("the panel believed the forged CF-Connecting-IP")

    def ban_cf(self):
        self.api("POST", "/api/ban", {"kind": "ip", "value": cloud.base.CLIENT, "duration": "1h", "note": "harness"})
        try:
            status, body, _ = fetch(self.p, path="/?banned")
            if status != 403:
                raise Failed("a banned visitor behind Cloudflare gets %d" % status)
        finally:
            for i in self.rules_of_client():
                self.api("POST", "/api/unban", {"id": i})
        status, body, _ = fetch(self.p, path="/?unbanned")
        if status != 200:
            raise Failed("after removing the ban: %d" % status)

    def listed(self):
        end = time.time() + 80                          # the panel looks at the web server's files once a minute
        while True:
            got = self.api("GET", "/api/sites")
            missing = [n for n in (self.d, self.p) if n not in got.get("sites", [])]
            if not missing:
                return "source: %s" % got.get("source")
            if time.time() > end:
                raise Failed("not in the panel's site list (%s) after 80 s: %s" % (got.get("source"), ", ".join(missing)))
            time.sleep(5)

    def up(self):
        self.login()
        for name, fn in (("DNS records", self.dns), ("certificate from Let's Encrypt", self.certificate), ("two sites on the web server", self.site),
                         ("certsync gives HAProxy the certificate", self.certsync), ("HTTPS with a verified certificate (DNS only)", self.direct),
                         ("names resolve", self.resolves), ("site through Cloudflare", self.through_cf),
                         ("real visitor address behind Cloudflare", self.real_address_cf), ("forged CF-Connecting-IP is ignored", self.forged_cf),
                         ("ban reaches a visitor behind Cloudflare", self.ban_cf), ("panel lists the new sites", self.listed)):
            if not self.check(name, fn) and name in ("DNS records", "certificate from Let's Encrypt", "two sites on the web server"):
                break
        with open(os.path.join(self.out, "domain.json"), "w") as f:
            json.dump({"combo": self.combo, "names": [self.d, self.p], "checks": self.checks,
                       "time": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}, f, indent=1)
        bad = [c for c in self.checks if c[1] == "fail"]
        print("%s: %s" % (self.inst, "%d domain check(s) FAILED" % len(bad) if bad else "all domain checks passed"))
        return 1 if bad else 0


def down(name=None):
    zid = zone_id()
    for r in records(zid, short_of(name) if name else None):
        cf("DELETE", "/zones/%s/dns_records/%s" % (zid, r["id"]))
        print("deleted %s" % r["name"])
    left = records(zid, short_of(name) if name else None)
    print("records left with the prefix: %d" % len(left))


if __name__ == "__main__":
    cmd, rest = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    if cmd == "up" and len(rest) == 1:
        sys.exit(Domain(rest[0]).up())
    elif cmd == "down":
        down(rest[0] if rest else None)
    elif cmd == "list":
        for r in records(zone_id()):
            print("%-40s %-15s %s" % (r["name"], r["content"], "proxied" if r["proxied"] else "DNS only"))
    else:
        raise SystemExit(__doc__)
