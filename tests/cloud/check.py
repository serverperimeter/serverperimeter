#!/usr/bin/env python3
"""The checks of tests/distro/check.py against a real server (see do.py), plus what only a real server can show:
the firewall, SELinux, a reboot. Requests come from this machine's public address.

    check.py main <name> <output directory>     install with --front apply and check; the panel stays up afterwards
    check.py end  <name> <output directory>     --front rollback and --uninstall, compared with the state before
    check.py --table result.json...
"""
import json
import os
import shlex
import socket
import subprocess
import sys
import time

import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
# both files are called check.py: load the one of tests/distro by path
_spec = importlib.util.spec_from_file_location("distro_check", os.path.join(HERE, "..", "distro", "check.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

STATE = os.environ.get("SP_CLOUD_STATE", "/root/.cache/gw-cloud")
Failed = base.Failed


def my_address(server):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((server, 9))
        return s.getsockname()[0]
    finally:
        s.close()


class Run(base.Run):
    def __init__(self, name, out):
        with open(os.path.join(STATE, "hosts.json")) as f:
            self.host = json.load(f)[name]
        base.SERVER = self.host["ip"]
        base.CLIENT = my_address(base.SERVER)
        # the defaults of request() were fixed when the module was read
        inner = base.request.__wrapped__ if hasattr(base.request, "__wrapped__") else base.request

        def request(host, path="/", **kw):
            kw.setdefault("src", base.CLIENT)
            kw.setdefault("dst", base.SERVER)
            return inner(host, path, **kw)
        request.__wrapped__ = inner
        base.request = request
        web = self.host["web"]
        super().__init__(name, "%s-%s%s-front-install-haproxy" % (name, web, "-cpanel" if self.host["panel"] else ""),
                         out, "1" if web != "none" else "0", "no", "1")
        self.web = web
        self.state_file = os.path.join(out, "state.json")

    # ---------- tools ----------

    def guest(self, *cmd, log=None, timeout=900):
        r = subprocess.run([os.path.join(HERE, "ssh.sh"), self.inst, " ".join(shlex.quote(c) for c in cmd)],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           universal_newlines=True, timeout=timeout)
        if log:
            with open(os.path.join(self.out, log), "w") as f:
                f.write("$ %s\n%s\nexit status %d\n" % (" ".join(cmd), r.stdout, r.returncode))
        return r.returncode, r.stdout

    def listeners(self):
        rc, out = self.sh("ss -Hltnp")
        res = {}
        for ln in out.splitlines():
            f = ln.split()
            port = f[3].rsplit(":", 1)[1]
            m = base.re.search(r'\(\("([^"]+)"', ln)
            if port in ("80", "443"):
                res[port] = m.group(1) if m else "?"
        return res

    def from_server(self, host):
        """Status a request from the server's own address gets: the second client of the ban check."""
        rc, out = self.sh("curl -s -o /dev/null -m 10 -w '%%{http_code}' -H 'Host: %s' http://%s/" % (host, base.SERVER))
        return out.strip()[-3:]

    # ---------- checks that differ on a real server ----------

    def install(self):
        cmd = ["/gw/payload/install.sh", "--install-haproxy", "--open-firewall"]
        cmd += ["--front", "apply"] if self.front else ["--apply-haproxy"]
        rc, out = self.guest(*cmd, log="install.log", timeout=1500)
        m = base.re.search(r"password: (\S+)", out)
        if m:
            self.password = m.group(1)
            with open(os.path.join(self.out, "admin.txt"), "w") as f:
                f.write("admin / %s\n" % self.password)
            os.chmod(os.path.join(self.out, "admin.txt"), 0o600)
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-900:]))
        if not m and os.path.exists(os.path.join(self.out, "admin.txt")):      # a repeated run: the account exists already
            with open(os.path.join(self.out, "admin.txt")) as f:
                self.password = f.read().split(" / ")[1].strip()
            return "the panel was installed before; password of the first run"
        if not m:
            raise Failed("no admin password in the output")

    def ban(self):
        self.expect(200, "before")
        self.api("POST", "/api/ban", {"kind": "ip", "value": base.CLIENT, "duration": "1h", "note": "harness"})
        try:
            self.expect(403, "next request after the ban")
            other = self.from_server("a.test")
            if other != "200":
                raise Failed("another address gets %s" % other)
        finally:
            for i in self.rules_of_client():
                self.api("POST", "/api/unban", {"id": i})
        self.expect(200, "next request after removing the ban")

    def real_ip(self):
        if self.host["panel"] == "cpanel":
            log = "/usr/local/apache/domlogs/a.test /etc/apache2/logs/domlogs/a.test"
        else:
            log = {"apache": "/var/log/apache2/a.test.log /var/log/httpd/a.test.log", "nginx": "/var/log/nginx/a.test.log",
                   "openlitespeed": "/var/log/ols-a.test.log"}[self.web]
        forged = ("X-Forwarded-For", "X-Real-IP", "X-Client-IP", "True-Client-IP", "Forwarded", "CF-Connecting-IP")
        for path, headers in [("/?plain", {})] + [("/?forged-" + h, {h: "192.0.2.66"}) for h in forged]:
            base.request("a.test", path, headers=headers)
            line = ""
            for _ in range(24):
                rc, line = self.sh("cat %s 2>/dev/null | grep -F '%s' | tail -n 1" % (log, path))
                if line.strip():
                    break
                time.sleep(0.5)
            if not line.lstrip('"').startswith(base.CLIENT + " "):
                raise Failed("access log for %s: %s" % (path, line.strip()[:200] or "no line"))

    # ---------- checks only a real server has ----------

    def units(self):
        want = ["serverperimeter", "haproxy", "rsyslog"] + (["serverperimeter-certsync.timer"] if self.front else [])
        rc, out = self.sh("for u in %s; do printf '%%s=%%s/%%s ' $u $(systemctl is-active $u) $(systemctl is-enabled $u 2>/dev/null); done" % " ".join(want))
        bad = [x for x in out.split() if not x.endswith("=active/enabled")]
        if bad:
            raise Failed(" ".join(bad))
        return out.strip()

    def wizard(self):
        """What the setup screen shows: no required path may be red, and the admin socket must take a command."""
        bad = ["%s (%s)" % (p["key"], p["detail"]) for p in self.api("GET", "/api/setup")["paths"] if p["required"] and not p["ok"]]
        if bad:
            raise Failed("required checks red: " + ", ".join(bad))
        sock = self.must("sed -n 's/^ *stats socket \\(\\S*\\).*level admin.*/\\1/p' /etc/haproxy/haproxy.cfg | head -n 1", "socket")
        rc, out = self.sh("echo 'show cli level' | $(command -v python3 /usr/libexec/platform-python | head -n 1) -c \"import socket,sys; s=socket.socket(socket.AF_UNIX); "
                          "s.connect('%s'); s.sendall(sys.stdin.read().encode()); print(s.recv(200).decode().strip())\"" % sock)
        if "admin" not in out:
            raise Failed("the stats socket %s answers: %s" % (sock, out.strip()[:120]))
        return "paths green, socket level admin"

    def firewall(self):
        rc, out = self.sh("if systemctl is-active -q firewalld; then echo firewalld; firewall-cmd --list-ports; "
                          "elif ufw status 2>/dev/null | grep -q 'Status: active'; then echo ufw; ufw status | grep 6969; "
                          "else echo none; fi")
        kind = out.split()[0] if out.split() else "?"
        if kind != "none" and "6969" not in out:
            raise Failed("%s is active and port 6969 is not open: %s" % (kind, out.strip()[:200]))
        return kind

    def selinux(self):
        rc, mode = self.sh("getenforce 2>/dev/null || echo none")
        mode = mode.strip()
        if mode == "none":
            return "no SELinux"
        # without a web server HAProxy keeps the sample configuration of its package, whose health checks SELinux denies
        sample = "" if self.front else "grep -vE 'comm=\"haproxy\".*dest=500[0-9]' | "
        rc, out = self.sh("tail -n +%d /var/log/audit/audit.log 2>/dev/null | grep -h 'avc:  denied' | %s" % (self.audit_from + 1, sample) +
                          "grep -E 'comm=\"(haproxy|serverperimeter|httpd|nginx|rsyslogd|in:imudp|rs:main)' | "
                          "sed -E 's/.*denied  \\{ ([^}]*)\\}.*comm=\"([^\"]*)\".*(name|path|dest|src)=\"?([^ \"]*).*tclass=([a-z_]*).*/\\2 \\1\\5 \\4/' | sort | uniq -c | sort -rn | head -n 8")
        if out.strip():
            raise Failed("%s; denials: %s" % (mode, " | ".join(" ".join(x.split()) for x in out.strip().splitlines())))
        return mode + ", no denial for haproxy, the panel, the web server or rsyslog"

    def reboot(self):
        self.sh("systemctl reboot")
        time.sleep(15)
        end = time.time() + 300
        while time.time() < end:
            try:
                rc, out = self.guest("true", timeout=30)
            except subprocess.TimeoutExpired:
                rc = 1
            if rc == 0:
                break
            time.sleep(6)
        else:
            raise Failed("no SSH five minutes after the reboot")
        for _ in range(30):                              # services start after sshd
            rc, out = self.sh("systemctl is-active serverperimeter haproxy | tr '\\n' ' '")
            if out.split() == ["active", "active"]:
                break
            time.sleep(4)
        else:
            raise Failed("after the reboot: serverperimeter haproxy = %s" % out.strip())
        end = time.time() + 90                           # the unit is active before the panel listens
        while True:
            try:
                self.panel()
                break
            except (OSError, Failed):
                if time.time() > end:
                    raise
                time.sleep(3)
        if self.front:
            self.proxy_owns_ports()
            self.sites()
        self.login()
        return "units, ports, sites, panel and sign-in"

    # ---------- the runs ----------

    def versions_(self):
        v = self.versions
        v["system"] = self.must(". /etc/os-release; echo \"$PRETTY_NAME\"", "os-release")
        if self.host["panel"] == "cpanel":
            v["web"] = self.must("echo \"cPanel $(cat /usr/local/cpanel/version), $(httpd -v | sed -n 's/^Server version: *//p')\"", "version")
        else:
            cmd = {"apache": "$(command -v apache2 httpd | head -n 1) -v | sed -n 's/^Server version: *//p'",
                   "nginx": "nginx -v 2>&1 | sed 's/.*: //'", "openlitespeed": "sed 's/^/OpenLiteSpeed /' /usr/local/lsws/VERSION",
                   "none": "echo no web server"}[self.web]
            v["web"] = self.must(cmd, "web server version")

    def main(self):
        self.versions_()
        before = None
        if self.front:
            if not self.check("before: the sites answer", self.sites):
                return self.finish()
            before = {"listeners": self.listeners(), "sites": self.state_of_sites()}
        self.audit_from = int(self.sh("[ -r /var/log/audit/audit.log ] && wc -l </var/log/audit/audit.log || echo 0")[1].split()[0])
        if not self.check("install.sh", self.install):
            return self.finish()                         # nothing below means anything without it
        v = self.versions
        v["haproxy"] = self.sh("haproxy -v 2>/dev/null | awk 'NR==1{print $3}'")[1].strip()
        v["panel"] = self.sh("cat /opt/serverperimeter/VERSION")[1].strip()[:20]
        self.check("steps the docs leave to the admin", self.manual_steps)
        self.check("firewall lets the panel port through", self.firewall)
        self.check("panel answers over HTTPS", self.panel)
        panel = self.check("sign in with the printed password", self.login)
        self.check("haproxy -c without warnings", self.cfg)
        self.check("units active and enabled", self.units)
        if panel:
            self.check("setup screen: required checks, admin socket", self.wizard)
        for name, fn, need in (("HAProxy owns 80 and 443", self.proxy_owns_ports, False),
                               ("sites through HAProxy", self.sites, False),
                               ("request visible in the panel in 15 s", self.visible, True),
                               ("request log in UTC", self.times, False),
                               ("ban: 403, then 200 again", self.ban, True),
                               ("challenge page and verification", self.challenge, True),
                               ("web server logs the real address", self.real_ip, False)):
            if not self.front:
                self.skip(name, "no web server on this machine")
            elif need and not panel:
                self.checks.append([name, "fail", "no session"])
            else:
                self.check(name, fn)
        self.check("second install.sh run", self.again) if self.front else self.skip("second install.sh run", "")
        self.check("SELinux", self.selinux)
        self.check("reboot", self.reboot)
        with open(self.state_file, "w") as f:
            json.dump({"before": before, "password": self.password, "checks": self.checks, "notes": self.notes,
                       "versions": self.versions}, f)
        os.chmod(self.state_file, 0o600)
        return self.finish()

    def end(self):
        with open(self.state_file) as f:
            st = json.load(f)
        self.checks, self.notes, self.versions, self.password = st["checks"], st["notes"], st["versions"], st["password"]
        if self.front:
            self.check("--front rollback", self.rollback, st["before"])
            if os.path.exists(os.path.join(self.out, "domain.json")):
                self.check("rollback keeps sites added after the switch", self.late_sites)
        else:
            self.skip("--front rollback", "no --front")
        self.check("uninstall leaves a valid setup", self.uninstall)
        return self.finish()

    def late_sites(self):
        """The sites domain.py added while HAProxy was in front: the web server itself must serve them again, with
        the certificate it was given, on ports 80 and 443."""
        import ssl
        with open(os.path.join(self.out, "domain.json")) as f:
            names = json.load(f)["names"]
        for host in names:
            s = ssl.create_default_context().wrap_socket(socket.create_connection((base.SERVER, 443), 15), server_hostname=host)
            try:
                s.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: gw-harness/1.0\r\nConnection: close\r\n\r\n" % host).encode())
                data = b""
                while True:
                    part = s.recv(65536)
                    if not part:
                        break
                    data += part
            finally:
                s.close()
            if b" 200 " not in data.split(b"\r\n", 1)[0] or ("site %s " % host).encode() not in data:
                raise Failed("%s: %s" % (host, data[:160].decode("utf-8", "replace")))
        rc, out = self.sh("ss -Hltnp | awk '$4 ~ /:(80|443)$/' | grep -c haproxy")
        if out.strip() != "0":
            raise Failed("HAProxy still listens on 80 or 443")
        return "%d sites, verified certificate, served by the web server" % len(names)

    def uninstall(self):
        rc, out = self.guest("/gw/payload/install.sh", "--uninstall", "--apply-haproxy", log="uninstall.log")
        if rc:
            raise Failed("exit status %d: %s" % (rc, out[-900:]))
        self.must("! grep -E 'ServerPerimeter|hpm|SERVERPERIMETER' /etc/haproxy/haproxy.cfg", "left in haproxy.cfg")
        self.must("[ ! -e /etc/systemd/system/serverperimeter.service ] && [ ! -e /opt/serverperimeter/serverperimeter ]", "files left")
        if self.front:
            self.sites()

    def finish(self):
        for unit in ("serverperimeter", "haproxy", "rsyslog", "apache2", "httpd", "nginx", "lsws", "lshttpd"):
            rc, out = self.sh("journalctl -u %s -n 200 --no-pager -o short 2>/dev/null | tail -n 200" % unit)
            if out.strip() and "No entries" not in out:
                with open(os.path.join(self.out, unit + ".log"), "w") as f:
                    f.write(out)
        rc, cfg = self.sh("cat /etc/haproxy/haproxy.cfg 2>/dev/null")
        with open(os.path.join(self.out, "haproxy.cfg"), "w") as f:
            f.write(cfg)
        path = os.path.join(self.out, "result.json")
        with open(path, "w") as f:
            json.dump({"combo": self.combo, "time": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "versions": self.versions,
                       "checks": self.checks, "notes": self.notes}, f, indent=1)
        print("\n" + base.table([path]) + "\n")
        bad = [c for c in self.checks if c[1] == "fail"]
        print("%s: %s   (logs: %s)" % (self.combo, "%d check(s) FAILED" % len(bad) if bad else "all checks passed", self.out))
        return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--table"]:
        print(base.table(sys.argv[2:]))
    elif len(sys.argv) == 4 and sys.argv[1] in ("main", "end"):
        os.makedirs(sys.argv[3], exist_ok=True)
        r = Run(sys.argv[2], sys.argv[3])
        sys.exit(r.main() if sys.argv[1] == "main" else r.end())
    else:
        raise SystemExit(__doc__)
