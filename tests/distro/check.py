#!/usr/bin/env python3
"""Installs ServerPerimeter in a prepared instance and checks it as a client would. Started by run.sh inside the network
namespace of the instance; commands reach the instance through enter.sh.

    check.py <instance> <combination> <output directory> <front 0|1> <haproxy yes|no> <keep 0|1>
    check.py --table result.json...          one Markdown table of several runs
"""
import calendar
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER, CLIENT, OTHER = "203.0.113.10", "198.51.100.7", "198.51.100.8"
SITES = {"a": "content-a-4711", "b": "content-b-4711", "c": "content-c-4711"}
MARK = {"pass": "pass", "fail": "**FAIL**", "skip": "-"}


def table(paths):
    runs = []
    for p in paths:
        with open(p) as f:
            runs.append(json.load(f))
    names = []
    for r in runs:
        names += [c[0] for c in r["checks"] if c[0] not in names]
    lines = ["| Check | " + " | ".join(r["combo"] for r in runs) + " |", "|---|" + "---|" * len(runs)]
    for key in ("system", "haproxy", "panel", "web"):
        lines.append("| %s | " % key + " | ".join(r["versions"].get(key) or "-" for r in runs) + " |")
    for n in names:
        lines.append("| %s | " % n + " | ".join(MARK[{c[0]: c[1] for c in r["checks"]}.get(n, "skip")] for r in runs) + " |")
    return "\n".join(lines)


class Failed(Exception):
    pass


class Reply:
    def __init__(self, status, headers, raw, cn):
        self.status, self.headers, self.raw, self.cn = status, headers, raw, cn
        self.body = raw.decode("utf-8", "replace")


def request(host, path="/", tls=False, method="GET", body=None, headers=None, port=None, src=CLIENT, dst=SERVER, timeout=15):
    """One request from the client address; the certificate is not verified, its name is returned."""
    s = socket.create_connection((dst, port or (443 if tls else 80)), timeout, (src, 0))
    cn = None
    try:
        if tls:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname=host)
            m = re.search(rb"[a-z]\.test", s.getpeercert(True))
            cn = m.group(0).decode() if m else "other"
        conn = http.client.HTTPConnection(host, timeout=timeout)
        conn.sock = s
        conn.request(method, path, body, dict({"User-Agent": "gw-harness/1.0", "Connection": "close"}, **(headers or {})))
        r = conn.getresponse()
        return Reply(r.status, r.headers, r.read(), cn)
    finally:
        s.close()


class Run:
    def __init__(self, inst, combo, out, front, haproxy, keep):
        self.inst, self.combo, self.out = inst, combo, out
        self.front, self.haproxy, self.keep = front == "1", haproxy == "yes", keep == "1"
        self.checks, self.notes, self.versions = [], [], {}
        self.web = next(w for w in ("apache", "nginx", "openlitespeed", "none") if "-%s" % w in combo)
        self.cookie = self.password = None

    # ---------- tools ----------

    def guest(self, *cmd, log=None, timeout=600):
        r = subprocess.run([os.path.join(HERE, "enter.sh"), self.inst, "--"] + list(cmd), stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, universal_newlines=True, timeout=timeout)
        if log:
            with open(os.path.join(self.out, log), "w") as f:
                f.write("$ %s\n%s\nexit status %d\n" % (" ".join(cmd), r.stdout, r.returncode))
        return r.returncode, r.stdout

    def sh(self, script):
        return self.guest("bash", "-c", script)

    def must(self, script, what):
        rc, out = self.sh(script)
        if rc:
            raise Failed("%s: %s" % (what, out.strip()[-600:]))
        return out.strip()

    def check(self, name, fn, *args):
        t = time.time()
        try:
            detail, state = fn(*args) or "", "pass"
        except (Failed, OSError, ValueError, LookupError, TypeError, AttributeError, StopIteration, http.client.HTTPException, subprocess.SubprocessError) as e:
            detail, state = "%s%s" % ("" if isinstance(e, Failed) else type(e).__name__ + ": ", e), "fail"
        self.checks.append([name, state, detail])
        print("   %-4s %-46s %5.1fs  %s" % (state, name, time.time() - t, " ".join(detail.split())[:400 if state == "fail" else 100]), flush=True)
        return state == "pass"

    def skip(self, name, why):
        self.checks.append([name, "skip", why])

    def note(self, text):
        self.notes.append(text)
        print("   note %s" % text, flush=True)

    def api(self, method, path, body=None):
        r = request("panel", path, tls=True, method=method, port=6969, body=None if body is None else json.dumps(body),
                    headers={"Cookie": self.cookie, "Content-Type": "application/json"})
        if r.status != 200:
            raise Failed("%s %s: %d %s" % (method, path, r.status, r.body[:300]))
        return json.loads(r.body)

    def listeners(self):
        """{port: program} for 80 and 443, as the instance's kernel reports them."""
        out = subprocess.check_output(["ss", "-Hltnp"], universal_newlines=True)
        res = {}
        for ln in out.splitlines():
            f = ln.split()
            port = f[3].rsplit(":", 1)[1]
            m = re.search(r'\(\("([^"]+)"', ln)
            if port in ("80", "443"):
                res[port] = m.group(1) if m else "?"
        return res

    def state_of_sites(self):
        """What a visitor gets from every site: [status, Location, content, certificate name]."""
        res = {}
        for s in "abc":
            for tls in (False, True):
                if s == "a" and tls:
                    continue
                r = request(s + ".test", tls=tls)
                res["%s://%s.test/" % ("https" if tls else "http", s)] = [r.status, r.headers.get("Location"),
                                                                       "yes" if SITES[s] in r.body else "no", r.cn]
        return res

    # ---------- checks ----------

    def sites(self):
        got = self.state_of_sites()
        for url, (status, loc, body, cn) in got.items():
            name = url.split("/")[2]
            if url == "http://c.test/":
                if status not in (301, 302, 307, 308) or not (loc or "").startswith("https://c.test/"):
                    raise Failed("%s: %s, Location %s; expected a redirect to https" % (url, status, loc))
            elif status != 200 or body != "yes":
                raise Failed("%s: status %s, own content: %s" % (url, status, body))
            if cn not in (None, name):
                raise Failed("%s: certificate of %s" % (url, cn))
        return "%d addresses" % len(got)

    def proxy_owns_ports(self):
        got = self.listeners()
        if got != {"80": "haproxy", "443": "haproxy"}:
            raise Failed("listeners: %s" % got)

    def cfg(self):
        rc, out = self.sh("haproxy -c -f /etc/haproxy/haproxy.cfg $([ -d /etc/haproxy/conf.d ] && echo -f /etc/haproxy/conf.d) 2>&1")
        warn = [ln for ln in out.splitlines() if re.search(r"\[(WARNING|ALERT)\]|warning", ln, re.I)]
        if rc or warn:
            raise Failed(out[-800:])

    def install(self):
        cmd = ["/gw/payload/install.sh"]
        if self.front:
            cmd += ["--front", "apply"]
        else:
            cmd += ["--apply-haproxy"]
        if not self.haproxy:
            cmd.append("--install-haproxy")
        rc, out = self.guest(*cmd, log="install.log", timeout=900)
        m = re.search(r"password: (\S+)", out)
        if m:
            self.password = m.group(1)
            with open(os.path.join(self.out, "admin.txt"), "w") as f:
                f.write("admin / %s\n" % self.password)
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-900:]))
        if not m:
            raise Failed("no admin password in the output")

    def manual_steps(self):
        """The steps docs/install.md leaves to the administrator, if install.sh has not done them."""
        rc, out = self.sh("grep -lsE 'serverperimeter' /etc/rsyslog.conf /etc/rsyslog.d/*.conf")
        if not out.strip():
            self.note("manual step: request log for rsyslog")
            self.must("cp /opt/serverperimeter/deploy/rsyslog-serverperimeter.conf /etc/rsyslog.d/40-serverperimeter.conf && systemctl restart rsyslog",
                      "rsyslog")
        rc, out = self.sh("grep -qs /var/log/haproxy.log /etc/logrotate.d/* && grep -qs dateext /etc/logrotate.conf /etc/logrotate.d/haproxy")
        if rc:
            self.note("manual step: log rotation")
            self.must("cp /opt/serverperimeter/deploy/logrotate-haproxy /etc/logrotate.d/haproxy", "logrotate")
        if self.must("date +%z", "date") != "+0000":
            rc, out = self.sh("systemctl show haproxy -p Environment | grep -q TZ=UTC")
            if rc:
                self.note("manual step: UTC for HAProxy")
                self.must("mkdir -p /etc/systemd/system/haproxy.service.d && cp /opt/serverperimeter/deploy/systemd/haproxy-utc.conf "
                          "/etc/systemd/system/haproxy.service.d/serverperimeter-utc.conf && systemctl daemon-reload && "
                          "systemctl restart haproxy", "time zone")
        self.must("logrotate -d /etc/logrotate.conf >/dev/null 2>/gw/logrotate.log || { tail -n 5 /gw/logrotate.log; exit 1; }", "logrotate -d")
        if not self.front:
            rc, out = self.sh("systemctl is-active --quiet haproxy")
            if rc:
                self.note("manual step: enable and start HAProxy")
                self.must("systemctl enable --now haproxy", "start")
            self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy", "reload")

    def panel(self):
        r = request("panel", "/login", tls=True, port=6969)
        if r.status != 200 or "<form" not in r.body:
            raise Failed("status %d" % r.status)

    def login(self):
        r = request("panel", "/login", tls=True, port=6969, method="POST",
                    body=urllib.parse.urlencode({"user": "admin", "password": self.password or ""}),
                    headers={"Content-Type": "application/x-www-form-urlencoded"})
        c = (r.headers.get("Set-Cookie") or "").split(";")[0]
        if r.status != 302 or not c:
            raise Failed("status %d" % r.status)
        self.cookie = c
        me = self.api("GET", "/api/me")
        if me["name"] != "admin" or me["role"] != "admin":
            raise Failed("signed in as %s" % me)
        return "then sent to " + r.headers["Location"]

    def visible(self):
        request("a.test")
        end = time.time() + 15
        t = time.time()
        while time.time() < end:
            s = self.api("GET", "/api/stats?m=5")
            rows = [r for r in s["ips"] if r["ip"] == CLIENT]
            if rows and "a.test" in rows[0]["hosts"]:
                return "after %.1f s" % (time.time() - t)
            time.sleep(0.5)
        rc, out = self.sh("ls -l /var/log/haproxy.log; tail -n 3 /var/log/haproxy.log")
        raise Failed("not in /api/stats after 15 s. %s" % out)

    def times(self):
        """The newest request must not lie more than two minutes from now (time zone mistakes are whole hours)."""
        out = self.must("tail -n 1 /var/log/haproxy.log", "log")
        m = re.search(r"\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d)", out)
        if not m:
            raise Failed("the newest log line is not a request: %s" % out)
        age = time.time() - calendar.timegm(time.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S"))
        if abs(age) > 120:
            raise Failed("the log is %.0f s off UTC: %s" % (age, out))

    def expect(self, status, what, **kw):
        r = request("a.test", **kw)
        if r.status != status:
            raise Failed("%s: status %d instead of %d" % (what, r.status, status))
        return r

    def rules_of_client(self):
        return [r["id"] for r in self.api("GET", "/api/bans?all=1") if r["value"].split("/")[0] == CLIENT]

    def ban(self):
        self.expect(200, "before")
        self.api("POST", "/api/ban", {"kind": "ip", "value": CLIENT, "duration": "1h", "note": "harness"})
        try:
            self.expect(403, "next request after the ban")
            r = request("a.test", src=OTHER)
            if r.status != 200:
                raise Failed("another address gets %d" % r.status)
        finally:
            for i in self.rules_of_client():
                self.api("POST", "/api/unban", {"id": i})
        self.expect(200, "next request after removing the ban")

    def challenge(self):
        self.api("POST", "/api/ban", {"kind": "ip", "value": CLIENT, "action": "challenge", "duration": "1h", "note": "harness"})
        try:
            r = self.expect(403, "challenged request")
            if "/__hpm/" not in r.body:
                raise Failed("not the challenge page: %s" % r.body[:200])
            r = self.expect(200, "/__hpm/nonce", path="/__hpm/nonce")
            j = json.loads(r.body)
            n = 0
            while int(hashlib.sha256(("%s:%d" % (j["n"], n)).encode()).hexdigest(), 16) >> (256 - j["d"]):
                n += 1
            r = self.expect(200, "/__hpm/verify", path="/__hpm/verify", method="POST", body=json.dumps({"n": j["n"], "c": str(n)}),
                            headers={"Content-Type": "application/json"})
            r = self.expect(200, "request with the cookie", headers={"Cookie": r.headers["Set-Cookie"].split(";")[0]})
            if SITES["a"] not in r.body:
                raise Failed("solved, but not the site's content")
        finally:
            for i in self.rules_of_client():
                self.api("POST", "/api/unban", {"id": i})

    def real_ip(self):
        logs = {"apache": "/var/log/apache2/a.test.log /var/log/httpd/a.test.log", "nginx": "/var/log/nginx/a.test.log",
                "openlitespeed": "/var/log/ols-a.test.log", "none": "/var/log/gw-origin.log"}[self.web]
        forged = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "Forwarded", "CF-Connecting-IP")
        for path, headers in [("/?plain", {})] + [("/?forged-" + h, {h: "192.0.2.66"}) for h in forged]:
            request("a.test", path, headers=headers)
            line = ""
            for _ in range(20):
                rc, line = self.sh("cat %s 2>/dev/null | grep -F '%s' | tail -n 1" % (logs, path))
                if line.strip():
                    break
                time.sleep(0.5)
            if not line.lstrip('"').startswith(CLIENT + " "):
                raise Failed("access log for %s: %s" % (path, line.strip()[:200] or "no line"))

    def again(self):
        rc, out = self.guest("/gw/payload/install.sh", *(["--front", "apply"] if self.front else ["--apply-haproxy"]), log="install-again.log")
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-600:]))
        self.cookie and self.api("GET", "/api/me")
        self.sites()

    def rollback(self, before):
        rc, out = self.guest("/gw/payload/install.sh", "--front", "rollback", log="rollback.log")
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-900:]))
        got = {"listeners": self.listeners(), "sites": self.state_of_sites()}
        if got != before:
            raise Failed("before %s, now %s" % (before, got))

    def uninstall(self):
        rc, out = self.guest("/gw/payload/install.sh", "--uninstall", "--apply-haproxy", log="uninstall.log")
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-900:]))
        self.must("! grep -E 'ServerPerimeter|hpm|SERVERPERIMETER' /etc/haproxy/haproxy.cfg", "left in haproxy.cfg")
        self.cfg()
        self.must("[ ! -e /etc/systemd/system/serverperimeter.service ] && [ ! -e /opt/serverperimeter/serverperimeter ]", "files left")
        if not self.front:
            self.must("systemctl reload haproxy", "reload")
        self.sites()

    # ---------- the run ----------

    def main(self):
        v = self.versions
        v["system"] = self.must(". /etc/os-release; echo \"$PRETTY_NAME\"", "os-release")
        v["web"] = {"apache": "$(command -v apache2 httpd | head -n 1) -v | sed -n 's/^Server version: *//p'", "nginx": "nginx -v 2>&1 | sed 's/.*: //'",
                    "openlitespeed": "sed 's/^/OpenLiteSpeed /' /usr/local/lsws/VERSION", "none": "echo test origin"}[self.web]
        v["web"] = self.must(v["web"], "web server version")
        own = self.front or not self.haproxy
        before = None
        if self.web != "none" or not own:
            ok = self.check("before: the sites answer", self.sites)
            if not ok:
                return self.finish()
            before = {"listeners": self.listeners(), "sites": self.state_of_sites()}
        self.check("install.sh", self.install)
        v["haproxy"] = self.sh("haproxy -v 2>/dev/null | awk 'NR==1{print $3}'")[1].strip()
        v["panel"] = self.sh("cat /opt/serverperimeter/VERSION")[1].strip()[:20]
        self.check("steps the docs leave to the admin", self.manual_steps)
        self.check("panel answers over HTTPS", self.panel)
        if self.check("sign in with the printed password", self.login):
            panel = True
        else:
            panel = False
        self.check("haproxy -c without warnings", self.cfg)
        proxied = self.front or self.haproxy
        for name, fn, need in (("HAProxy owns 80 and 443", self.proxy_owns_ports, False),
                               ("sites through HAProxy", self.sites, False),
                               ("request visible in the panel in 15 s", self.visible, True),
                               ("request log in UTC", self.times, False),
                               ("ban: 403, then 200 again", self.ban, True),
                               ("challenge page and verification", self.challenge, True),
                               ("web server logs the real address", self.real_ip, False)):
            if not proxied:
                self.skip(name, "HAProxy is not in front in this run")
            elif name == "web server logs the real address" and not self.front and self.web != "none":
                self.skip(name, "the web server was configured by the harness")
            elif need and not panel:
                self.checks.append([name, "fail", "no session"])
            else:
                self.check(name, fn)
        self.check("second install.sh run", self.again) if proxied else self.skip("second install.sh run", "")
        if self.keep:
            for n in ("--front rollback", "uninstall leaves a valid setup"):
                self.skip(n, "--keep")
        else:
            if self.front:
                self.check("--front rollback", self.rollback, before)
            else:
                self.skip("--front rollback", "no --front")
            if proxied:
                self.check("uninstall leaves a valid setup", self.uninstall)
        return self.finish()

    def finish(self):
        for unit in ("serverperimeter", "haproxy", "rsyslog", "apache2", "httpd", "nginx", "lsws", "lshttpd"):
            rc, out = self.sh("tail -n 200 /var/log/gw-units/%s.service.log 2>/dev/null" % unit)
            if out.strip():
                with open(os.path.join(self.out, unit + ".log"), "w") as f:
                    f.write(out)
        self.sh("cp /etc/haproxy/haproxy.cfg /gw/haproxy.cfg")
        path = os.path.join(self.out, "result.json")
        with open(path, "w") as f:
            json.dump({"combo": self.combo, "time": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "versions": self.versions,
                       "checks": self.checks, "notes": self.notes}, f, indent=1)
        print("\n" + table([path]) + "\n")
        bad = [c for c in self.checks if c[1] == "fail"]
        print("%s: %s   (logs: %s)" % (self.combo, "%d check(s) FAILED" % len(bad) if bad else "all checks passed", self.out))
        return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--table"]:
        print(table(sys.argv[2:]))
    else:
        sys.exit(Run(*sys.argv[1:7]).main())
