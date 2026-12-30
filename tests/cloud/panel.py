#!/usr/bin/env python3
"""The panel on a test server that run.sh has already installed: what an administrator, visitors and the panel's own jobs
do with it, looked at from outside (HTTP API, requests as a visitor), in its files and database and in the running HAProxy.

    panel.py <name> [word...]     all checks, or only those whose name holds one of the words
    panel.py --list               the names of the checks
    panel.py --routes             the GET addresses that "every GET address answers" asks, read from rs/src

Needs `run.sh <name> main` before it. Paid modules need the vendor's key (/root/.sp-licence-key) and the tool sp-licence
(cargo build --manifest-path rs/Cargo.toml --bin sp-licence).
SP_BINARY=FILE   puts that build in place of the installed program first, for example a debug build, which reports locks
                 taken in opposite orders
SP_MYSQL=NAME    the one server that gets a MySQL server for the check of the MySQL page (default gw-deb13-apache)
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check as cloud  # noqa: E402
import features  # noqa: E402
import routes  # noqa: E402

base, Failed = cloud.base, cloud.Failed
ROOT = os.path.join(HERE, "..", "..")
DROPIN = "/etc/systemd/system/serverperimeter.service.d"
# What the checks run on the server beside the panel: its database, HAProxy's admin socket, lines in the request log.
HELPER = r'''
import atexit, json, os, re, socket, sqlite3, time
PATHS = json.load(open("/opt/gw-test/paths.json"))


class db:
    _conn = None

    @classmethod
    def conn(cls):
        if cls._conn is None:
            cls._conn = sqlite3.connect(PATHS["db_path"], timeout=30)
            atexit.register(cls._conn.commit)
        return cls._conn

    @classmethod
    def get_setting(cls, key):
        row = cls.conn().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    @classmethod
    def set_setting(cls, key, value):
        cls.conn().execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?, ?)", (key, json.dumps(value)))
        cls.conn().commit()


def haproxy(command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(30)
    s.connect(PATHS["stats_socket"])
    s.sendall(command.encode() + b"\n")
    parts = []
    while True:
        part = s.recv(1 << 20)
        if not part:
            return b"".join(parts).decode("utf-8", "replace")
        parts.append(part)


def in_zone(tz):
    os.environ["TZ"] = tz
    time.tzset()
    return time.localtime()


def name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def names(host):
    try:
        return socket.getaddrinfo(host, None)
    except OSError:
        return []


def day_start(tz, back=0):
    n = in_zone(tz)
    return int(time.mktime((n.tm_year, n.tm_mon, n.tm_mday - back, 0, 0, 0, 0, 0, -1)))


def line(ts, ip, host, uri, st=200, ua="Mozilla/5.0 test", act="-", cc="ZZ", asn="AS64500", fp="abcd0001", start=""):
    """A request as HAProxy logs it (deploy/haproxy/frontend-rules.cfg.tpl)."""
    at = time.strftime("%d/%b/%Y:%H:%M:%S", time.gmtime(ts)) + ".%03d" % (ts % 1 * 1000)
    return '%shaproxy[1]: %s %s direct %s [%s] fe_http %d 100 3 "GET %s%s" "%s" %s %s "-" %s -\n' % (start, ip, cc, asn, at, st, host, uri, ua, fp, act, ip)


def log(requests):
    """Requests of addresses nobody here has, at the end of the log, behind the start the syslog daemon writes."""
    with open(PATHS["log_file"], errors="replace") as f:
        real = [ln for ln in f if "haproxy[" in ln]
    start = real[-1].split("haproxy[")[0]
    with open(PATHS["log_file"], "a") as f:
        f.write("".join(line(start=start, **r) for r in requests))
'''
# Put before every stand-in: Python 3.6 (EL 8) has no ThreadingHTTPServer
SERVER = '''import http.server, socketserver
class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
'''
# Stands in for Telegram, a webhook receiver and (when port 25 is free) the mail server; every message is one JSON line.
SINK = r'''
import base64, email, email.header, hashlib, hmac, http.server, json, os, socket, threading, time
OUT, UPDATES = "/tmp/gw-sink.jsonl", "/tmp/gw-updates.json"
def note(**kw):
    with open(OUT, "a") as f:
        f.write(json.dumps(kw) + "\n")
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body, result = self.rfile.read(int(self.headers.get("Content-Length") or 0)), {}
        if "/getUpdates" in self.path:                   # what people wrote to the bot: the list in UPDATES
            waiting = json.load(open(UPDATES)) if os.path.exists(UPDATES) else []
            result = [u for u in waiting if u["update_id"] >= json.loads(body)["offset"]]
            if not result:
                time.sleep(2)
        elif "/sendMessage" in self.path:
            note(kind="telegram", token=self.path.split("/bot", 1)[1].split("/")[0], body=json.loads(body))
        else:
            good = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest() == self.headers.get("X-SP-Signature")
            note(kind="webhook", signed=good, body=json.loads(body))
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"ok": True, "result": result}).encode())
    def log_message(self, *a): pass
def smtp():
    try:
        srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 25)); srv.listen(5)
    except OSError as e:
        note(kind="smtp-unavailable", why=str(e)); return
    note(kind="smtp-ready")
    while True:
        c, _ = srv.accept(); f = c.makefile("rwb"); say = lambda s: (f.write(s + b"\r\n"), f.flush())
        say(b"220 sink"); got = {"kind": "email"}; data = None
        for ln in f:
            if data is not None:
                if ln.rstrip(b"\r\n") == b".":
                    m = email.message_from_bytes(b"".join(data)); data = None
                    got["subject"] = str(email.header.make_header(email.header.decode_header(m["Subject"])))
                    got["to"], got["sender"], got["text"] = m["To"], m["From"], m.get_payload(decode=True).decode("utf-8")
                    note(**got); say(b"250 ok")
                else:
                    data.append(ln)
            elif ln[:4].upper() == b"EHLO": f.write(b"250-sink\r\n"); say(b"250 8BITMIME")
            elif ln[:4].upper() == b"DATA": data = []; say(b"354 go")
            elif ln[:4].upper() == b"QUIT": say(b"221 bye"); break
            else: say(b"250 ok")
        c.close()
threading.Thread(target=smtp, daemon=True).start()
Server(("127.0.0.1", 8099), H).serve_forever()
'''
# A stand-in for api.abuseipdb.com on the test server: one key with quota, one whose quota is spent, the rest refused.
FAKE_ABUSE = r'''
import http.server, json, urllib.parse
LISTED, GOOD, SPENT = %(listed)s, "%(good)s", "%(spent)s"
COUNT = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        ep, key = u.path.rsplit("/", 1)[-1], self.headers.get("Key", "")
        name = "good" if key == GOOD else "spent" if key == SPENT else "other"
        COUNT[ep + ":" + name] = COUNT.get(ep + ":" + name, 0) + 1
        COUNT["last"] = self.path
        open("/tmp/fake_abuse.count", "w").write(json.dumps(COUNT))
        limit = 500000 if ep == "check" else 5
        if name == "other":
            return self.out(401, {"errors": [{"detail": "Authentication failed."}]}, None)
        if name == "spent":
            return self.out(429, {"errors": [{"detail": "Daily rate limit exceeded."}]}, (1000 if ep == "check" else 10, 0))
        if ep == "blacklist":
            rows = [{"ipAddress": ip, "abuseConfidenceScore": 100, "countryCode": "ZZ", "lastReportedAt": "2026-12-25T10:00:00+00:00"} for ip in LISTED][:int(q.get("limit", 10000))]
            return self.out(200, {"meta": {}, "data": rows}, (limit, limit - COUNT[ep + ":good"]))
        ip = q.get("ipAddress", "")
        if ip.endswith(".250"):
            return self.out(422, {"errors": [{"detail": "The ip address must be a valid IP."}]}, (limit, limit - 1))
        score = 90 if int(ip.rsplit(".", 1)[-1]) >= 50 else 0
        self.out(200, {"data": {"ipAddress": ip, "abuseConfidenceScore": score, "totalReports": 12 if score else 0, "countryCode": "ZZ"}}, (limit, limit - COUNT[ep + ":good"]))
    def out(self, status, body, quota):
        data = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data)))
        if quota:
            self.send_header("X-RateLimit-Limit", str(quota[0])); self.send_header("X-RateLimit-Remaining", str(quota[1])); self.send_header("X-RateLimit-Reset", "4102444800")
        self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
Server(("127.0.0.1", 8099), H).serve_forever()
'''


# A stand-in for the sites the threat lists come from: /<list>/<n>. `/tmp/fake_feeds.small` makes one list tiny.
FAKE_FEEDS = r'''
import http.server, json, os
ME = "%(me)s"
LISTS = {"spamhaus_drop/0": "# test\n45.155.207.0/24 ; SBL1\n" + ME + "\n10.0.0.0/8\n", "spamhaus_drop/1": "2a00:dead::/32\n",
         "firehol_level1/0": "\n".join("45.155.%%d.%%d" %% (208 + i // 250, 1 + i %% 250) for i in range(200)) + "\n",
         "tor_exit/0": "45.155.206.1\n", "spamhaus_edrop/0": ""}
COUNT = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        key = self.path.strip("/")
        COUNT[key] = COUNT.get(key, 0) + 1
        open("/tmp/fake_feeds.count", "w").write(json.dumps(COUNT))
        text = LISTS.get(key)
        if key == "firehol_level1/0" and os.path.exists("/tmp/fake_feeds.small"):
            text = "45.155.208.1\n45.155.208.2\n"
        data = (text or "").encode()
        self.send_response(200 if text is not None else 404); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
Server(("127.0.0.1", 8098), H).serve_forever()
'''


# A stand-in for the address lists Google publishes: /<key>.json. `/tmp/fake_google.mode`: "me" puts this client on
# the first list, "gone" makes the second list fail.
FAKE_GOOGLE = r'''
import http.server, json, os
ME = "%(me)s"
LISTS = {"common-crawlers": ["192.0.2.0/24", "2001:db8:1::/64"], "special-crawlers": ["192.0.2.0/24", "198.51.100.8/29"], "user-triggered-fetchers": ["198.51.100.64/27"],
         "user-triggered-fetchers-google": ["198.51.100.128/27"], "user-triggered-agents": ["198.51.100.200/32"]}
COUNT = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        key = self.path.strip("/").replace(".json", "")
        mode = open("/tmp/fake_google.mode").read().split() if os.path.exists("/tmp/fake_google.mode") else []
        COUNT[key] = COUNT.get(key, 0) + 1
        open("/tmp/fake_google.count", "w").write(json.dumps(COUNT))
        nets = LISTS.get(key)
        if nets is None or (key == "special-crawlers" and "gone" in mode):
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        nets = nets + ([ME + "/32"] if key == "common-crawlers" and "me" in mode else [])
        data = json.dumps({"creationTime": "2026-12-25T00:00:00", "prefixes": [{"ipv6Prefix" if ":" in n else "ipv4Prefix": n} for n in nets]}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
Server(("127.0.0.1", 8097), H).serve_forever()
'''


# A stand-in for the crawler operators' address lists: /<bot key>/<n>. Only OpenAI's is there, with this client on it.
FAKE_BOTFEEDS = r'''
import http.server, json
ME = "%(me)s"
COUNT = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        key = self.path.strip("/")
        COUNT[key] = COUNT.get(key, 0) + 1
        open("/tmp/fake_botfeeds.count", "w").write(json.dumps(COUNT))
        if not key.startswith("openai/"):
            self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers(); return
        nets = [ME + "/32", "10.0.0.0/8"] if key == "openai/0" else ["2001:db8:77::/48"] if key == "openai/1" else []
        data = json.dumps({"creationTime": "2026-12-25T00:00:00.000000", "prefixes": [{"ipv6Prefix" if ":" in n else "ipv4Prefix": n} for n in nets]}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
Server(("127.0.0.1", 8096), H).serve_forever()
'''


# A stand-in for AbuseIPDB's report endpoint: notes what was reported and answers as the service does.
FAKE_REPORT = r'''
import http.server, json, urllib.parse
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()))
        form["key"] = self.headers.get("Key", "")
        open("/tmp/fake_report.log", "a").write(json.dumps(form) + "\n")
        data = json.dumps({"data": {"ipAddress": form.get("ip"), "abuseConfidenceScore": 77}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def log_message(self, *a): pass
Server(("127.0.0.1", 8097), H).serve_forever()
'''


def licence(*args):
    """A licence signed with the vendor's key; the tool is built with cargo and stays on this machine."""
    tool = next((p for p in (os.path.join(ROOT, "rs", "target", kind, "sp-licence") for kind in ("release", "debug")) if os.path.exists(p)), None)
    if not tool:
        raise Failed("sp-licence is not built: cargo build --manifest-path rs/Cargo.toml --bin sp-licence")
    r = subprocess.run([tool, "sign", "--key", "/root/.sp-licence-key", "--name", "Cloud Test"] + list(args), check=True, stdout=subprocess.PIPE,
                       universal_newlines=True, timeout=30)
    return r.stdout.strip()


class Panel(features.Features, cloud.Run):
    # ---------- tools ----------

    def put(self, local, remote):
        subprocess.run([os.path.join(HERE, "ssh.sh"), "--put", self.inst, local, remote], check=True, timeout=600)

    def text(self, remote, content, mode="644"):
        self.must("mkdir -p %s && printf %%s %s > %s && chmod %s %s" % (os.path.dirname(remote), shlex.quote(content), remote, mode, remote), remote)

    def py(self, code):
        """Python on the server, with HELPER at hand. Returns what it printed."""
        rc, out = self.sh("PYTHONPATH=/opt/gw-test python3 -c " + shlex.quote("from gwt import *\n" + code))
        if rc:
            raise Failed("python on the server: %s" % out.strip()[-400:])
        return out.strip()

    def value(self, expression):
        return json.loads(self.py("print(json.dumps(%s))" % expression).splitlines()[-1])

    def sql(self, query):
        return self.value("[list(r) for r in db.conn().execute(%r).fetchall()]" % query)

    def log(self, requests):
        """Adds requests of made-up addresses to the request log. Each: ip, host, uri and what else HELPER's `line`
        takes; `ago`: seconds before now."""
        self.py("now = time.time()\nlog([dict(r, ts=now - r.pop('ago', 0)) for r in json.loads(%r)])" % json.dumps(requests))

    def call(self, method, path, body=None, cookie=None, key=None, timeout=60):
        """Status and JSON answer, as the signed-in administrator unless a session or an API key is given."""
        headers = {"Content-Type": "application/json", "X-SP-Lang": "tr"}
        headers.update({"Authorization": "Bearer " + key} if key else {"Cookie": cookie or self.cookie})
        r = base.request("panel", path, tls=True, method=method, port=6969, body=None if body is None else json.dumps(body), headers=headers, timeout=timeout)
        try:
            return r.status, json.loads(r.body)
        except ValueError:
            raise Failed("%s %s: %d %s" % (method, path, r.status, r.body[:200]))

    def ask(self, method, path, body=None, want=200, **who):
        st, j = self.call(method, path, body, **who)
        if st != want:
            raise Failed("%s %s %s: %d instead of %d: %s" % (method, path, str(body)[:120], st, want, str(j)[:300]))
        return j

    def until(self, what, test, seconds=20):
        end = time.time() + seconds
        while True:
            v = test()
            if v:
                return v
            if time.time() > end:
                raise Failed(what)
            time.sleep(1)

    def licensed(self):
        """All paid modules, for two days."""
        self.ask("POST", "/api/licence", {"text": licence("--days", "2")})

    def start_sink(self):
        self.text("/opt/gw-sink.py", SERVER + SINK)
        self.sh("pkill -f '[g]w-sink.py'")
        self.must("rm -f /tmp/gw-sink.jsonl /tmp/gw-updates.json; setsid -f python3 /opt/gw-sink.py > /tmp/gw-sink.log 2>&1; sleep 2", "stand-in for Telegram")

    def sink(self):
        """What the stand-in was sent."""
        rc, out = self.sh("cat /tmp/gw-sink.jsonl 2>/dev/null")
        return [json.loads(ln) for ln in out.splitlines() if ln.startswith("{")]

    def add(self, **rule):
        st, j = self.call("POST", "/api/ban", rule)
        if st != 200 or not j.get("ok"):
            raise Failed("rule %s refused: %d %s" % (rule, st, j))
        if j.get("warn"):
            raise Failed("rule %s: %s" % (rule, j["warn"]))
        return j

    def in_file(self, name):
        rc, out = self.sh("cat /etc/haproxy/hpm/%s.map" % name)
        return dict(ln.split(" ", 1) for ln in out.splitlines() if " " in ln)

    def running(self, name):
        out = self.py("print(haproxy('show map /etc/haproxy/hpm/%s.map'))" % name)
        return dict(ln.split(" ", 2)[1:3] for ln in out.splitlines() if ln.startswith("0x"))

    def both(self, name, key, value=None, present=True):
        """The entry is (or is not) in the map file and in the running HAProxy."""
        f, r = self.in_file(name), self.running(name)
        for where, m in (("file", f), ("running HAProxy", r)):
            if present and (key not in m or (value and m[key] != value)):
                raise Failed("%s.map in the %s: %s is %s" % (name, where, key, m.get(key, "missing")))
            if not present and key in m:
                raise Failed("%s.map in the %s still has %s" % (name, where, key))

    def last_audit(self, action):
        rows = self.sql("SELECT id, actor, action, payload, undo FROM enf_audit WHERE action = '%s' ORDER BY id DESC LIMIT 1" % action)
        if not rows:
            raise Failed("no audit record %s" % action)
        i, actor, act, payload, undo = rows[0]
        return i, actor, json.loads(payload), json.loads(undo) if undo else None

    def clean(self):
        ids = [r["id"] for r in self.api("GET", "/api/bans?all=1") if (r["note"] or "").startswith("gwt")]
        if ids:
            self.api("POST", "/api/unban/bulk", {"ids": ids})

    def wait_panel(self, seconds=90):
        end = time.time() + seconds
        while True:
            try:
                self.login()
                return
            except (OSError, Failed):
                if time.time() > end:
                    raise
                time.sleep(2)

    def docroot(self, host):
        """The folder of a site, as the panel's program finds it in the web server's configuration."""
        d = json.loads(self.must("/opt/serverperimeter/serverperimeter detect --json", "detect"))
        root = next((v["docroot"] for v in d["vhosts"] if host in v["names"] and v["docroot"]), None)
        if not root:
            raise Failed("the folder of %s is not known" % host)
        return root.rstrip("/")

    # ---------- checks ----------

    def deploy(self):
        """One program, one service. python3 is there for the stand-in services only; the panel needs none."""
        self.must("command -v python3 >/dev/null || { if command -v apt-get >/dev/null; then apt-get install -y -q python3; else dnf install -y -q python3; fi; }", "python3")
        self.text("/opt/gw-test/gwt.py", HELPER)
        self.must("cd /opt/serverperimeter && export SERVERPERIMETER_HOME=/opt/serverperimeter SERVERPERIMETER_CONFIG=/etc/serverperimeter/config.json && for k in db_path stats_socket log_file; do ./serverperimeter config get $k; done | "
                  "python3 -c 'import json, sys; json.dump(dict(zip((\"db_path\", \"stats_socket\", \"log_file\"), sys.stdin.read().split())), open(\"/opt/gw-test/paths.json\", \"w\"))'", "paths")
        self.text(DROPIN + "/gw-test.conf", "[Service]\nEnvironment=SP_TELEGRAM_API=http://127.0.0.1:8099\n")
        build = os.environ.get("SP_BINARY")
        if build:
            self.put(build, "/opt/serverperimeter/serverperimeter.new")
            self.must("cd /opt/serverperimeter && chmod 755 serverperimeter.new && mv serverperimeter.new serverperimeter", "the build")
        self.must("systemctl daemon-reload && systemctl restart serverperimeter", "restart")
        self.wait_panel()
        st = self.ask("GET", "/api/rs/status")
        version = self.must("cat /opt/serverperimeter/VERSION", "VERSION")
        if not build and st["version"] != version:
            raise Failed("the program says version %s, the package %s" % (st["version"], version))
        left = self.must("cd /opt/serverperimeter && ls -d venv app.py hpm requirements.txt 2>/dev/null; ls /run/serverperimeter-rules.sock /etc/systemd/system/serverperimeter-front.service 2>/dev/null; true", "files")
        if left:
            raise Failed("left of older versions: %s" % left)
        ports = self.must("ss -Hltnp | awk '$4 ~ /:69[67][0-9]$/ {print $4, $NF}' | sed -E 's/.*:(69[0-9]+) .*\\(\\(\"([^\"]+)\".*/\\1=\\2/' | sort -u | tr '\\n' ' '", "listeners").split()
        if ports != ["6969=serverperimeter", "6970=serverperimeter"]:
            raise Failed("listeners: %s" % ports)
        time.sleep(3)                                      # the maps are written at the start
        self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl reset-failed haproxy; systemctl is-active -q haproxy || systemctl start haproxy", "HAProxy with the maps as written")
        return "version %s%s; 6969 and 6970 belong to the one program" % (st["version"], ", build of SP_BINARY" if build else "")

    def kinds(self):
        """One rule of every kind lands in its map, in the file and in the running HAProxy, and leaves it again."""
        want = [({"kind": "ip", "value": "198.18.0.7"}, "ban", "198.18.0.7"),
                ({"kind": "net", "value": "198.18.9.77/24"}, "ban", "198.18.9.0/24"),
                ({"kind": "ip", "value": "2001:db8::5"}, "ban", "2001:db8::5"),
                ({"kind": "ip", "value": "198.18.0.8", "action": "challenge"}, "chal_ip", "198.18.0.8"),
                ({"kind": "ip", "value": "198.18.0.9", "action": "allow"}, "wl", "198.18.0.9"),
                ({"kind": "asn", "value": "as64500"}, "asn_ban", "AS64500"),
                ({"kind": "asn", "value": "64501", "action": "challenge"}, "chal_asn", "AS64501"),
                ({"kind": "cc", "value": "zz"}, "cc_ban", "ZZ"),
                ({"kind": "cc", "value": "ZY", "action": "challenge"}, "chal_cc", "ZY"),
                ({"kind": "cc", "value": "zx", "host": "B.test"}, "cc_host_ban", "b.test:ZX"),
                ({"kind": "fp", "value": "DEADBEEF"}, "fp_ban", "deadbeef"),
                ({"kind": "url", "value": "/gwt-chal", "host": "b.test", "action": "challenge"}, "chal_url", r"^b\.test/gwt-chal")]
        ids = []
        for rule, name, key in want:
            j = self.add(note="gwt kinds", duration="1h", **rule)
            ids.append(j["id"])
            self.both(name, key, "id%d" % j["id"])
        listed = {r["id"] for r in self.api("GET", "/api/bans?all=1")}
        if not set(ids) <= listed:
            raise Failed("not all listed: %s" % sorted(set(ids) - listed))
        j = self.api("POST", "/api/unban/bulk", {"ids": ids + [ids[0], 999999, "x"]})
        if j.get("removed") != len(ids):
            raise Failed("removed %s of %d" % (j.get("removed"), len(ids)))
        for rule, name, key in want:
            self.both(name, key, present=False)
        if "sys" not in self.in_file("wl").values() or "sys" not in self.running("wl").values():
            raise Failed("the protected networks are no longer in wl.map")
        return "%d rules in 9 maps, then gone" % len(ids)

    def refused(self):
        n = self.sql("SELECT COUNT(*) FROM enf_rules")[0][0]
        a = self.sql("SELECT COUNT(*) FROM enf_audit")[0][0]
        cases = [({"kind": "ip", "value": "10.1.2.3"}, "korumalı"), ({"kind": "ip", "value": base.SERVER}, "korumalı"),
                 ({"kind": "net", "value": "224.0.0.0/4"}, "force"), ({"kind": "ip", "value": "999.1.1.1"}, "IP"),
                 ({"kind": "asn", "value": "AS13335"}, "ASN"), ({"kind": "cc", "value": "TUR"}, "TUR"),
                 ({"kind": "url", "value": "/a("}, "ifade"), ({"kind": "url", "value": "/a b"}, "boşluk"),
                 ({"kind": "url", "value": "/(?<=a+)b"}, ""), ({"kind": "ip", "value": "198.18.0.1", "duration": "3w"}, "süre"),
                 ({"kind": "cc", "value": "ZZ", "action": "allow"}, "whitelist")]
        for rule, word in cases:
            st, j = self.call("POST", "/api/ban", dict(rule, note="gwt refused"))
            if st != 400 or j.get("ok") or word not in j.get("err", ""):
                raise Failed("%s: %d %s" % (rule, st, j))
        if self.sql("SELECT COUNT(*) FROM enf_rules")[0][0] != n or self.sql("SELECT COUNT(*) FROM enf_audit")[0][0] != a:
            raise Failed("a refused rule left a row behind")
        return "%d refusals, nothing written; HAProxy's own pattern check included" % len(cases)

    def url_rule(self):
        before = base.request("a.test", "/gwt-shut/x").status
        if before == 403:
            raise Failed("the path is shut before the rule exists")
        j = self.add(kind="url", value="/gwt-shut", host="a.test", note="gwt url", duration="1h")
        try:
            self.both("url_deny", r"^a\.test/gwt-shut", "id%d" % j["id"])
            self.expect(403, "the path of the rule", path="/gwt-shut/x")
            self.expect(200, "another path", path="/")
            r = base.request("b.test", "/gwt-shut/x")
            if r.status == 403:
                raise Failed("the rule of a.test also shuts b.test")
        finally:
            self.clean()
        self.expect(before, "after removing the rule", path="/gwt-shut/x")
        return "403 on the path of one site only, %d again after removal" % before

    def prolong_and_undo(self):
        """The same rule again is never shortened; every step can be taken back from the audit log."""
        ip = base.CLIENT
        j = self.add(kind="ip", value=ip, duration="1h", note="gwt undo")
        rid = j["id"]
        try:
            i, actor, p, undo = self.last_audit("add")
            if (actor, p["value"], undo) != ("admin", ip, {"op": "remove", "id": rid}):
                raise Failed("audit record of the addition: %s %s %s" % (actor, p, undo))
            self.expect(403, "banned")
            st, j = self.call("POST", "/api/ban", {"kind": "ip", "value": ip, "duration": "perm"})
            if not j.get("updated") or j["id"] != rid:
                raise Failed("longer duration: %s" % j)
            st, j = self.call("POST", "/api/ban", {"kind": "ip", "value": ip, "duration": "1h"})
            if not j.get("already") or j.get("updated"):
                raise Failed("shorter duration: %s" % j)
            row = [r for r in self.api("GET", "/api/bans") if r["id"] == rid][0]
            if row["duration"] != "perm" or row["expires"] is not None:
                raise Failed("after prolonging: %s" % row)
            up = self.last_audit("update")[0]
            st, j = self.call("POST", "/api/audit/%d/undo" % up)
            row = [r for r in self.api("GET", "/api/bans") if r["id"] == rid][0]
            if st != 200 or row["duration"] != "1h" or not row["expires"]:
                raise Failed("taking the prolongation back: %d %s %s" % (st, j, row))
            self.api("POST", "/api/unban", {"value": ip})
            self.expect(200, "after removal")
            rm = self.last_audit("remove")
            if rm[3] != {"op": "restore", "id": rid}:
                raise Failed("audit record of the removal: %s" % (rm,))
            self.api("POST", "/api/audit/%d/undo" % rm[0])
            self.expect(403, "removal taken back")
            self.both("ban", ip, "id%d" % rid)
            st, j = self.call("POST", "/api/audit/%d/undo" % rm[0])
            if st != 400:
                raise Failed("the same record taken back twice: %d %s" % (st, j))
            self.api("POST", "/api/audit/%d/undo" % i)
            self.expect(200, "addition taken back")
            self.both("ban", ip, present=False)
        finally:
            for x in self.rules_of_client():
                self.api("POST", "/api/unban", {"id": x})
        return "403/200 follow every step"

    def many(self):
        n = 400
        t0 = time.time()
        key = self.new_key("gwt.many", "operator")
        out = self.py("import http.client, ssl, threading\n"
                      "bad, t = [], time.time()\n"
                      "def work(part):\n"
                      "    c = http.client.HTTPSConnection('127.0.0.1', 6969, context=ssl._create_unverified_context(), timeout=60)\n"
                      "    for i in part:\n"
                      "        rule = {'kind': 'ip', 'value': '198.19.%%d.%%d' %% (i // 250, i %% 250 + 1), 'duration': '24h', 'note': 'gwt many'}\n"
                      "        c.request('POST', '/api/ban', json.dumps(rule), {'Authorization': 'Bearer %s', 'Content-Type': 'application/json'})\n"
                      "        j = json.loads(c.getresponse().read().decode())\n"
                      "        if not j.get('ok'): bad.append(j)\n"
                      "ts = [threading.Thread(target=work, args=(range(k, %d, 4),)) for k in range(4)]\n"
                      "[x.start() for x in ts]; [x.join() for x in ts]\n"
                      "print(json.dumps([bad[:3], round(time.time() - t, 2)]))" % (key, n))
        bad, secs = json.loads(out.splitlines()[-1])
        self.drop_keys()
        if bad:
            raise Failed("additions failed: %s" % bad)
        f, r = self.in_file("ban"), self.running("ban")
        mine = [k for k in f if k.startswith("198.19.")]
        if len(mine) != n or any(r.get(k) != f[k] for k in mine):
            raise Failed("%d in the file, %d of them in the running HAProxy" % (len(mine), sum(1 for k in mine if k in r)))
        who = self.sql("SELECT DISTINCT created_by FROM enf_rules WHERE note = 'gwt many'")
        if who != [["api:gwt.many"]]:
            raise Failed("made by %s" % who)
        self.clean()
        if any(k.startswith("198.19.") for k in self.running("ban")) or any(k.startswith("198.19.") for k in self.in_file("ban")):
            raise Failed("entries left after removing all")
        return "%d rules from a script with an API key, four at a time, in %s s; removed in one call (%.0f s in all)" % (n, secs, time.time() - t0)

    def expiry(self):
        """A rule whose time is up is dropped by the panel on its own."""
        j = self.add(kind="ip", value="198.18.3.3", duration="1h", note="gwt expiry")
        old = self.add(kind="ip", value="198.18.3.4", duration="idle1d", note="gwt expiry")
        self.py("c = db.conn(); c.execute('UPDATE enf_rules SET expires = 5 WHERE id = %d'); "
                "c.execute('UPDATE enf_rules SET created = created - 90000 WHERE id = %d'); c.commit()" % (j["id"], old["id"]))
        end = time.time() + 75
        while time.time() < end:
            if not self.sql("SELECT COUNT(*) FROM enf_rules WHERE active = 1 AND id IN (%d, %d)" % (j["id"], old["id"]))[0][0]:
                break
            time.sleep(5)
        else:
            raise Failed("still active 75 s after its end")
        self.both("ban", "198.18.3.3", present=False)
        self.both("ban", "198.18.3.4", present=False)
        rows = self.sql("SELECT actor, undo FROM enf_audit WHERE action = 'expire' ORDER BY id DESC LIMIT 2")
        if [r[0] for r in rows] != ["system", "system"] or sorted(bool(r[1]) for r in rows) != [False, True]:
            raise Failed("audit records of the expiry: %s" % rows)
        if {j["id"], old["id"]} & {r["id"] for r in self.api("GET", "/api/bans?all=1")}:
            raise Failed("an expired rule is still listed")
        self.ask("POST", "/api/unban", {"value": "198.18.3.3"}, want=400)
        return "fixed end and days of silence, both dropped within 75 s"

    def last_hit(self):
        self.add(kind="ip", value=base.CLIENT, duration="idle1d", note="gwt hit")
        try:
            for _ in range(3):
                time.sleep(1)
                self.expect(403, "banned")
            end = time.time() + 100
            while True:
                row = self.sql("SELECT last_hit, created FROM enf_rules WHERE active = 1 AND note = 'gwt hit'")[0]
                if row[0]:
                    break
                if time.time() > end:
                    raise Failed("no last hit written 100 s after the requests")
                time.sleep(5)
            if not row[1] - 1 <= row[0] <= time.time() + 5:
                raise Failed("last hit %s, made %s" % (row[0], row[1]))
            shown = [r for r in self.api("GET", "/api/bans") if r["note"] == "gwt hit"][0]
            if not shown["hits_60m"] or abs(shown["expires"] - (shown["last_hit"] + 86400)) > 1:
                raise Failed("as listed: %s" % shown)
        finally:
            self.clean()
        return "written %d s after the rule was made; the end moves with it" % (row[0] - row[1])

    def panel_down(self):
        """While the panel is stopped the sites are served and the rules hold; at its start it repairs what was changed
        behind its back."""
        self.add(kind="ip", value="198.18.4.4", duration="1h", note="gwt down")
        self.add(kind="url", value="/gwt-down", host="a.test", duration="1h", note="gwt down")
        self.must("systemctl stop serverperimeter", "stop")
        try:
            self.expect(200, "a site without the panel")
            self.expect(403, "a rule without the panel", path="/gwt-down")
            # one entry lost in the running HAProxy, a foreign one in the file
            self.py("haproxy('del map /etc/haproxy/hpm/ban.map 198.18.4.4')")
            self.must("echo '198.18.4.99 idx' >> /etc/haproxy/hpm/ban.map", "file")
        finally:
            self.must("systemctl start serverperimeter", "start")
            self.wait_panel()
        time.sleep(3)
        rid = self.sql("SELECT id FROM enf_rules WHERE value = '198.18.4.4' AND active = 1")[0][0]
        self.both("ban", "198.18.4.4", "id%d" % rid)
        self.both("ban", "198.18.4.99", present=False)
        self.clean()
        return "sites served, a rule held; maps repaired at the start"

    def reload_and_restart(self):
        self.add(kind="ip", value=base.CLIENT, duration="1h", note="gwt reload")
        try:
            self.expect(403, "banned")
            self.must("systemctl reload haproxy", "reload")
            time.sleep(3)
            self.expect(403, "after the reload")
            j = self.add(kind="ip", value="198.18.5.5", duration="1h", note="gwt reload")
            self.both("ban", "198.18.5.5", "id%d" % j["id"])
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            j = self.add(kind="ip", value="198.18.5.6", duration="1h", note="gwt reload")
            self.both("ban", "198.18.5.6", "id%d" % j["id"])
            self.expect(403, "after restarting the panel")
        finally:
            self.clean()
        self.expect(200, "after removal")
        return "rules hold over a HAProxy reload and a restart of the panel"

    def mode(self):
        """The switch in the top bar: with everyone let through a ban does nothing; the maps say what the panel says."""
        self.add(kind="ip", value=base.CLIENT, duration="1h", note="gwt mode")
        try:
            self.expect(403, "banned")
            st, j = self.call("POST", "/api/mode", {"mode": "permit"})
            if (st, j.get("mode")) != (200, "permit"):
                raise Failed("permit: %d %s" % (st, j))
            self.both("mode", "mode", "permit")
            self.expect(200, "banned, but everyone is let through")
            st, j = self.call("POST", "/api/mode", {"mode": "deny", "allow": ["198.18.6.0/24"]})
            if st != 200 or j["allow"] != ["198.18.6.0/24", base.CLIENT]:
                raise Failed("deny: %d %s" % (st, j))
            self.both("mode", "mode", "deny")
            self.both("mode_allow", base.CLIENT, "admin")
            self.both("mode_allow", "198.18.6.0/24", "admin")
            self.both("mode_allow", "127.0.0.1", "self")
            self.expect(403, "let through by the mode, still banned by the rule")
            if self.from_server("a.test") != "200":
                raise Failed("the server itself is shut out")
            st, j = self.call("POST", "/api/mode", {"mode": "open"})
            if st != 400:
                raise Failed("unknown mode: %d %s" % (st, j))
            i, actor, p, undo = self.last_audit("mode")
            if (actor, p["mode"], p["prev"], undo) != ("admin", "deny", "permit", {"mode": "permit"}):
                raise Failed("audit record: %s %s %s" % (actor, p, undo))
        finally:
            st, j = self.call("POST", "/api/mode", {"mode": "normal", "allow": []})
            self.clean()
        if st != 200 or self.in_file("mode") or self.running("mode"):
            raise Failed("back to normal: %d %s, map %s" % (st, j, self.running("mode")))
        self.expect(200, "normal again")
        return "permit lifts a ban, deny lists who turned it on, normal empties the map"

    def config_file(self):
        """haproxy.cfg has one writer: the rate limit and the decision order go through it, HAProxy keeps running,
        and a text HAProxy refuses never reaches the file."""
        cfg = lambda: self.must("cat /etc/haproxy/haproxy.cfg", "haproxy.cfg")
        pid = lambda: self.must("systemctl show -p MainPID --value haproxy", "pid")
        self.call("POST", "/api/ratelimit", {"enabled": False, "req_per_min": 300, "block_minutes": 10})
        before, main = cfg(), pid()
        st, j = self.call("POST", "/api/ratelimit", {"enabled": True, "req_per_min": 7777, "block_minutes": 3})
        try:
            if st != 200 or not j.get("ok") or not j.get("applied"):
                raise Failed("rate limit on: %d %s" % (st, j))
            st, j2 = self.call("POST", "/api/ratelimit", {"req_per_min": 0})
            if st != 400 or j2.get("req_per_min") != 7777:
                raise Failed("a limit of 0: %d %s" % (st, j2))
            st, j2 = self.call("GET", "/api/ratelimit")
            if (j2.get("enabled"), j2.get("applied")) != (True, True):
                raise Failed("as shown: %s" % j2)
            on = cfg()
            if on == before or "7777" not in on:
                raise Failed("the rate limit is not in haproxy.cfg")
            if self.must("cat /etc/haproxy/haproxy.cfg.hpm-prev", "previous file") != before:
                raise Failed("the previous file was not kept")
            self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl is-active -q haproxy", "HAProxy after the change")
            if pid() != main:
                raise Failed("HAProxy was restarted, not reloaded")
            self.expect(200, "site after the reload")
            i, actor, p, undo = self.last_audit("setting")
            if actor != "admin" or p.get("key") != "ratelimit" or not p["new"]["enabled"] or not undo:
                raise Failed("audit record of the limit: %s %s %s" % (actor, p, undo))
            st, j2 = self.call("POST", "/api/audit/%d/undo" % i)
            if st != 200 or cfg() != before or self.api("GET", "/api/ratelimit")["enabled"]:
                raise Failed("taking the limit back: %d %s; file as before: %s" % (st, j2, cfg() == before))
            order = [l["id"] for l in self.api("GET", "/api/order")["layers"]]
            moved = [x for x in order if x != "cc"]
            moved.insert(moved.index("ban"), "cc")
            st, j = self.call("POST", "/api/order", {"order": moved, "off": ["fp"]})
            if st != 200 or not j.get("ok") or not j.get("changed"):
                raise Failed("new order: %d %s" % (st, str(j)[:200]))
            st, j = self.call("POST", "/api/order", {"order": moved[1:]})
            if st != 400:
                raise Failed("an order with a layer missing: %d" % st)
            st, j = self.call("POST", "/api/order", {"order": order, "off": [], "simulate": True})
            if st != 200 or "changed_requests" not in j:
                raise Failed("dry run: %d %s" % (st, str(j)[:120]))
            i, actor, p, undo = self.last_audit("karar-sırası")
            if actor != "admin" or p["order"] != moved or p["off"] != ["fp"]:
                raise Failed("audit record: %s %s" % (actor, p))
            text = cfg()
            if "# [kapalı] Parmak izi banı" not in text or not text.index("cc_ban.map") < text.index("/ban.map"):
                raise Failed("the new order is not in haproxy.cfg")
            now = [l["id"] for l in self.api("GET", "/api/order")["layers"]]
            if now != moved:
                raise Failed("the screen shows %s" % now)
            good = cfg()
            # an administrator's own mistake in the file: HAProxy refuses the next text, and nothing is put in its place
            self.must("cp -p /etc/haproxy/haproxy.cfg /tmp/gwt-good.cfg && printf '\\nbogus directive here\\n' >> /etc/haproxy/haproxy.cfg", "a mistake in haproxy.cfg")
            try:
                broken = cfg()
                st, j = self.call("POST", "/api/ratelimit", {"enabled": True, "req_per_min": 8888})
                if st != 400 or "haproxy -c" not in j.get("err", "") or cfg() != broken or self.api("GET", "/api/ratelimit")["enabled"]:
                    raise Failed("a refused text: %d %s; file changed: %s" % (st, j, cfg() != broken))
                self.must("test ! -e /etc/haproxy/haproxy.cfg.hpm-new && systemctl is-active -q haproxy", "nothing left behind")
            finally:
                self.must("mv /tmp/gwt-good.cfg /etc/haproxy/haproxy.cfg", "the file as it was")
            if cfg() != good:
                raise Failed("the file is not what it was before the mistake")
        finally:
            back = [self.call("POST", "/api/order/reset", {}), self.call("POST", "/api/ratelimit", {"enabled": False, "req_per_min": 300, "block_minutes": 10})]
        if [b[0] for b in back] != [200, 200] or not back[0][1].get("changed") or cfg() != before:
            raise Failed("back to the start: %s; file as before: %s" % ([(b[0], str(b[1])[:80]) for b in back], cfg() == before))
        self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl is-active -q haproxy", "HAProxy at the end")
        self.expect(200, "site at the end")
        return "rate limit and order written and loaded without a restart; a refused text left the file alone"

    def verification(self):
        """The verification of visitors: its settings, the whole way of a visitor, a token past its time."""
        if self.must("ss -Hltn 'sport = :6970' | awk '{print $4}'", "listener") != "127.0.0.1:6970":
            raise Failed("the verification port is open to others")
        st, j = self.call("POST", "/api/challenge", {"difficulty": 12, "ttl_hours": 3})
        try:
            if (st, j.get("difficulty")) != (200, 12):
                raise Failed("settings: %d %s" % (st, j))
            st, j2 = self.call("POST", "/api/challenge", {"difficulty": 40})
            if st != 400 or j2.get("difficulty") != 12:
                raise Failed("a difficulty of 40: %d %s" % (st, j2))
            out = json.loads(self.must("curl -s -m 5 -H 'X-Forwarded-For: 198.18.8.8' http://127.0.0.1:6970/__hpm/nonce", "nonce"))
            if out.get("d") != 12 or out["n"].split(".")[1] != "12":
                raise Failed("nonce after the change: %s" % out)
            a = self.must("curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1:6970/__hpm/t/nosuchtoken", "trap link").strip()
            if a != "404":
                raise Failed("an unknown trap link: %s" % a)
            self.challenge()                               # the whole way: page, nonce, solution, cookie, site
            rows = self.sql("SELECT token, expires FROM chal_tokens ORDER BY created DESC LIMIT 1")
            token, exp = rows[0]
            if abs(exp - (time.time() + 3 * 3600)) > 120:
                raise Failed("the token lasts until %s" % exp)
            self.both("chal_ok", token, str(int(exp)))
            self.py("c = db.conn(); c.execute('UPDATE chal_tokens SET expires = 5'); c.commit()")
            end = time.time() + 70
            while token in self.running("chal_ok"):
                if time.time() > end:
                    raise Failed("the token is still in the running map 70 s after its end")
                time.sleep(5)
            if token in self.in_file("chal_ok"):
                raise Failed("the token is still in the file")
        finally:
            self.call("POST", "/api/challenge", {"difficulty": 16, "ttl_hours": 24})
        return "nonce, solution and cookie; an unknown trap link is a 404; a token past its time dropped"

    def stack(self):
        """What the program detects on this server is what was installed; the sites of the web server reach the panel."""
        a = json.loads(self.must("/opt/serverperimeter/serverperimeter detect --json", "detect"))
        name = {"apache": "apache", "nginx": "nginx", "openlitespeed": "openlitespeed", "none": ""}[self.web]
        system = self.must(". /etc/os-release; echo \"$PRETTY_NAME\"", "os-release")
        if a["os"]["name"] != system or (a["web"] or {"kind": ""})["kind"].lower() != name or bool(a["panel"]) != bool(self.host["panel"]):
            raise Failed("detected: %s, web server %s, control panel %s" % (a["os"]["name"], a["web"], a["panel"]))
        for port in ("80", "443") if self.front else ():
            if (a["ports"][port] or {}).get("process") != "haproxy":
                raise Failed("port %s: %s" % (port, a["ports"][port]))
        human = self.must("/opt/serverperimeter/serverperimeter detect", "summary")
        if system not in human or "Virtual hosts" not in human:
            raise Failed("summary: %s" % human[:300])
        if self.must("/opt/serverperimeter/serverperimeter detect --firewall; true", "firewall") != (a["firewall"] or ""):
            raise Failed("the firewall for the installer is not the one in the list: %s" % a["firewall"])
        st, j = self.call("GET", "/api/sites")
        if self.web != "none" and (j["source"] != "web" or not {"a.test", "b.test", "c.test"} <= set(j["sites"])):
            raise Failed("the sites of the web server: %s" % j)
        base.request("a.test", "/")
        time.sleep(3)
        st, h = self.call("GET", "/api/health")
        if "a.test" not in [r["host"] for r in h]:
            raise Failed("site health: %s" % [r["host"] for r in h])
        return "%d virtual hosts; %d sites from %s" % (len(a["vhosts"]), len(j["sites"]), j["source"])

    def setup(self):
        """The setup screen: every required row is green, a path is written to the file and taken back, equal ports are
        refused, plugins and the last step of the wizard are stored."""
        ask = self.ask
        s = ask("GET", "/api/setup")
        rows = {r["key"]: r for r in s["paths"]}
        bad = [k for k, r in rows.items() if r["required"] and not r["ok"]]
        if bad:
            raise Failed("required rows not ok: %s" % {k: rows[k]["detail"] for k in bad})
        if len(rows) != 13 or rows["port"]["path"] != 6969 or rows["chalport"]["path"] != 6970:
            raise Failed("rows: %s" % {k: r["path"] for k, r in rows.items()})
        stack = {x["key"]: x["value"] for x in s["stack"]}
        if not stack["os"] or bool(stack["web"]) != (self.web != "none") or (self.front and stack["http"] != "haproxy"):
            raise Failed("stack: %s" % stack)
        if s["restart"] != "systemctl restart serverperimeter" or s["restart_required"]:
            raise Failed("restart: %s, required %s" % (s["restart"], s["restart_required"]))
        if ask("POST", "/api/paths/check", {"key": "maps", "value": "/tmp"}) != {"ok": True, "soft": False, "detail": "ok"}:
            raise Failed("a directory that exists did not pass")
        if ask("POST", "/api/paths/check", {"key": "maps", "value": "/no/such"})["detail"] != "missing":
            raise Failed("a missing directory passed")
        before = self.must("cat /etc/serverperimeter/config.json", "config")
        j = ask("POST", "/api/paths", {"set": {"geoip": "/etc/hostname"}})
        row = next(r for r in j["paths"] if r["key"] == "geoip")
        on_disk = json.loads(self.must("cat /etc/serverperimeter/config.json", "config"))
        mode = self.must("stat -c %a /etc/serverperimeter/config.json", "mode")
        if not j["restart_required"] or row["saved"] != "/etc/hostname" or on_disk.get("geoip_map") != "/etc/hostname" or mode != "600":
            raise Failed("after saving: required %s, row %s, file %s, mode %s" % (j["restart_required"], row, on_disk.get("geoip_map"), mode))
        if [k for k in json.loads(before) if json.loads(before)[k] != on_disk.get(k) and k != "geoip_map"]:
            raise Failed("other values changed in the file")
        i, actor, payload, _ = self.last_audit("paths.set")
        if actor != "admin" or payload["set"] != {"geoip_map": "/etc/hostname"}:
            raise Failed("audit: %s %s" % (actor, payload))
        ask("POST", "/api/paths", {"set": {"geoip": "/no/such/file"}}, want=400)
        ask("POST", "/api/paths", {"set": {"port": rows["chalport"]["path"]}}, want=400)
        back = json.loads(before).get("geoip_map")
        j = ask("POST", "/api/paths", {"set": {"geoip": back}})
        if j["restart_required"] or json.loads(self.must("cat /etc/serverperimeter/config.json", "config")) != json.loads(before):
            raise Failed("the file is not what it was")
        was = {p["key"]: p["on"] for p in ask("GET", "/api/plugins")["plugins"]}
        now = {p["key"]: p["on"] for p in ask("POST", "/api/plugins", {"mysql": not was["mysql"]})["plugins"]}
        if now["mysql"] == was["mysql"] or self.value("db.get_setting('plugins')") != {"mysql": now["mysql"]}:
            raise Failed("plugins: %s" % now)
        ask("POST", "/api/plugins", {"mysql": was["mysql"]})
        ask("POST", "/api/setup/finish", {"ui": {"tz": "No/Such"}}, want=400)
        ask("POST", "/api/setup/finish", {"ui": {"tz": "Europe/Berlin", "brand": "  Test Panel  ", "lang": "de"}})
        ui = ask("GET", "/api/setup")["ui"]
        page = base.request("panel", "/login", tls=True, port=6969)
        if (ui["tz"], ui["brand"], ui["lang"]) != ("Europe/Berlin", "Test Panel", "de") or not {"tr", "en", "de"} <= set(ui["langs"]) or "Test Panel" not in page.body:
            raise Failed("interface settings: %s" % ui)
        i, actor, payload, _ = self.last_audit("setting")
        if payload.get("key") != "ui" or payload["new"].get("brand") != "Test Panel":
            raise Failed("audit of the last step: %s" % payload)
        ask("POST", "/api/setup/finish", {"ui": {"tz": s["ui"]["tz"], "brand": "", "lang": s["ui"]["lang"]}})
        end = ask("GET", "/api/setup")
        if end["ui"]["brand"] != "ServerPerimeter" or not end["done"] or end["needed"]:
            raise Failed("after the last step: %s %s %s" % (end["ui"]["brand"], end["done"], end["needed"]))
        return "13 rows, the required ones green; a path saved and taken back; equal ports refused; plugins and the last step stored"

    def licence(self):
        """Without a licence the paid modules answer 402 and the core works; a licence is accepted only when the
        vendor signed it, for this server, and its time has not passed; it stops opening doors when it ends."""
        sign = licence

        def status(path):
            return self.call("GET", path)[0]
        paid, free = ["/api/digest", "/api/dc", "/api/abuse", "/api/feeds", "/api/rdns"], ["/api/stats", "/api/bans", "/api/mode", "/api/sites", "/api/order", "/api/licence"]
        st, lic = self.call("GET", "/api/licence")
        if lic["state"] != "none" or any(m["on"] for m in lic["modules"]):
            raise Failed("a new server: %s" % lic)
        got = {p: status(p) for p in paid + free}
        if [p for p in paid if got[p] != 402] or [p for p in free if got[p] != 200]:
            raise Failed("without a licence: %s" % got)
        code, now = lic["machine"], int(time.time())
        for what, text, want in (("not a licence", "SP1.abc.def", "tanınmadı"), ("ended", sign("--expires", str(now - 60)), "süresi doldu"),
                                 ("another server", sign("--machine", "AAAA-BBBB-CCCC-DDDD"), "başka bir sunucu")):
            st, j = self.call("POST", "/api/licence", {"text": text})
            if st != 400 or want not in j.get("err", ""):
                raise Failed("%s: %d %s" % (what, st, j))
        if self.call("GET", "/api/licence")[1]["state"] != "none":
            raise Failed("a refused text was stored")
        st, j = self.call("POST", "/api/licence", {"text": sign("--modules", "digest", "--machine", code)})
        got = {p: status(p) for p in paid}
        if st != 200 or j["state"] != "valid" or not j["bound"] or got["/api/digest"] != 200 or got["/api/dc"] != 402:
            raise Failed("a licence for one module: %d %s %s" % (st, j, got))
        i, actor, payload, _ = self.last_audit("licence.set")
        if actor != "admin" or payload["name"] != "Cloud Test":
            raise Failed("audit: %s %s" % (actor, payload))
        st, j = self.call("POST", "/api/licence", {"text": sign("--expires", str(int(time.time()) + 20))})
        got = {p: status(p) for p in paid}
        if st != 200 or [p for p in paid if got[p] != 200]:
            raise Failed("a full licence: %d %s" % (st, got))
        time.sleep(55)                                  # its end passes; the panel looks again every half minute
        st, j = self.call("GET", "/api/digest")
        lic = self.call("GET", "/api/licence")[1]
        if st != 402 or j.get("licence") != "expired" or lic["state"] != "expired" or status("/api/stats") != 200:
            raise Failed("after its end: %d %s, state %s" % (st, j, lic["state"]))
        st, j = self.call("POST", "/api/licence", {"remove": True})
        if st != 200 or j["state"] != "none":
            raise Failed("removing: %d %s" % (st, j))
        self.last_audit("licence.remove")
        return "no licence: %d paid paths closed, core open; forged, ended and foreign licences refused; one-module and full licences honoured; closed again at its end" % len(paid)

    def digest(self):
        """The daily digest: yesterday's numbers in its text, sent through Telegram, the signed webhook and e-mail; at its
        hour it goes out once."""
        lic = licence("--days", "2")

        def ask(method, body=None, want=200):
            return self.ask(method, "/api/digest", body, want)

        sink = self.sink
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        self.start_sink()
        mail = any(x["kind"] == "smtp-ready" for x in sink())
        # yesterday and the day before, as the collector would have written them
        tz = self.api("GET", "/api/ui")["tz"]
        self.py("a = day_start(%r, 1); c = db.conn()\n" % tz +
                "rows = [(int(a) + 60 * i, h, n, 0, blk, e5, 3, n * ms) for i in range(0, 1440, 7) for h, n, blk, e5, ms in (('a.test', 40, 9, 1, 35), ('b.test', 12, 0, 0, 80))]\n"
                "rows += [(int(a) - 86400 + 60 * i, 'a.test', 30, 0, 5, 0, 0, 900) for i in range(0, 1440, 11)]\n"
                "c.executemany('INSERT OR REPLACE INTO minute_stats(minute, host, total, s4, s403, s5, chal, ms_sum) VALUES (?,?,?,?,?,?,?,?)', rows); c.commit()\n"
                "db.set_setting('telegram_token', '123:TESTTOKEN'); db.set_setting('alerts', dict(db.get_setting('alerts') or {}, chat_id='-100200'))\n"
                "db.set_setting('ip_webhook', {'url': 'http://127.0.0.1:8099/hook', 'secret': 's3cret', 'events': []})")
        g = ask("GET")
        text, now, prev = g["preview"], g["data"]["now"], g["data"]["prev"]
        # 206 minutes with 40 + 12 requests, the day before 131 with 30; on a server older than a day its own come on top
        if now["total"] < 206 * 52 or now["blocked"] < 206 or now["err5"] < 206 or prev["total"] < 131 * 30 or not {"a.test", "b.test"} <= {s["host"] for s in g["data"]["sites"]}:
            raise Failed("the numbers: %s" % str(g["data"])[:400])
        plain = re.sub(r"(?<=\d)[.,\u00a0\u202f ](?=\d{3}(?!\d))", "", text)       # 10.712 or 10,712, by language
        if str(now["total"]) not in plain or str(now["blocked"]) not in plain or "a.test" not in text:
            raise Failed("the text: %r" % text)
        ask("POST", {"hour": 24}, want=400)
        ask("POST", {"email": "no address"}, want=400)
        j = ask("POST", {"on": False, "hour": 3, "telegram": True, "webhook": True, "email": "ops@example.test" if mail else "", "send": True})
        time.sleep(3)
        got = {x["kind"]: x for x in sink()}
        tg, hook = got.get("telegram"), got.get("webhook")
        if not tg or tg["token"] != "123:TESTTOKEN" or tg["body"]["chat_id"] != "-100200" or tg["body"]["text"] != text:
            raise Failed("Telegram got %s" % str(tg)[:300])
        if not hook or not hook["signed"] or hook["body"]["kind"] != "digest" or hook["body"]["data"]["text"] != text:
            raise Failed("the webhook got %s" % str(hook)[:300])
        if mail:
            m = got.get("email")
            if not m or m["to"] != "ops@example.test" or m["subject"] != text.split("\n")[0] or m["text"].strip() != text:
                raise Failed("the mail server got %s" % str(m)[:400])
        if j["last"]["result"] != dict({"telegram": "ok", "webhook": "ok"}, **({"email": "ok"} if mail else {})):
            raise Failed("result: %s" % j["last"])
        i, actor, payload, undo = self.last_audit("setting")
        if payload.get("key") != "daily_digest" or payload["new"]["hour"] != 3 or not undo or undo.get("key") != "daily_digest":
            raise Failed("audit: %s %s" % (payload, undo))
        # at its hour, once; the loop looks every five minutes
        clock = lambda: self.value("list(in_zone(%r))[3:5]" % tz)
        if clock()[1] > 52:
            time.sleep(8 * 60)
        hour = clock()[0]
        self.py("c = db.conn(); c.execute(\"DELETE FROM settings WHERE key = 'daily_digest_sent'\"); c.commit()")
        before = len([x for x in sink() if x["kind"] == "telegram"])
        ask("POST", {"on": True, "hour": hour, "webhook": False, "email": ""})
        end = time.time() + 330
        while time.time() < end and len([x for x in sink() if x["kind"] == "telegram"]) == before:
            time.sleep(15)
        time.sleep(20)
        n = len([x for x in sink() if x["kind"] == "telegram"]) - before
        sent = self.sql("SELECT value FROM settings WHERE key = 'daily_digest_sent'")
        if n != 1 or not sent:
            raise Failed("at its hour: %d messages, sent mark %s" % (n, sent))
        ask("POST", {"on": False})
        self.call("POST", "/api/licence", {"remove": True})
        if self.call("GET", "/api/digest")[0] != 402:
            raise Failed("open without a licence")
        self.sh("pkill -f '[g]w-sink.py'")
        return "yesterday's numbers; Telegram, signed webhook%s, all with the text of the preview; once at its hour" % (" and e-mail" if mail else " (port 25 taken: no e-mail)")

    def datacentre(self):
        """The data centre screen: search, rules for a whole company switched on, changed and off again, rules for
        chosen operators."""
        lic = licence("--days", "2")

        ask = self.ask

        def rules():
            return {r[0]: r[1] for r in self.sql("SELECT value, action FROM enf_rules WHERE kind = 'asn' AND active = 1")}
        self.countries_loaded()
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        ov = ask("GET", "/api/dc?m=60")
        if sorted(ov) != ["companies", "m", "ruled", "sec", "total"]:
            raise Failed("overview: %s" % sorted(ov))
        cls = ask("POST", "/api/ipclass", {"items": [["8.8.8.8", "AS15169"], [base.CLIENT, "-"]]})
        if set(cls) != {"8.8.8.8", base.CLIENT} or cls["8.8.8.8"]["k"] not in ("hosting", "dc"):
            raise Failed("network kinds: %s" % cls)
        s = ask("GET", "/api/dc/search?q=hetzner")
        if not s["companies"] or not any("hetzner" in str(c).lower() for c in s["companies"]):
            raise Failed("search: %s" % str(s)[:300])
        co = min((c for c in s["companies"] if c["state"]["total"] >= 2), key=lambda c: c["state"]["total"])
        key, total = co["key"], co["state"]["total"]
        mine = [a["asn"] for a in s["asns"] if a["company"] == key]
        before = rules()
        j = ask("POST", "/api/dc/company", {"key": key, "on": True, "action": "challenge"})
        now = rules()
        if j["changed"] != total or j["state"] != {"total": total, "ruled": total, "deny": 0, "challenge": total} or j["errors"] or [a for a in mine if now.get(a) != "challenge"]:
            raise Failed("company on: %s; rules %s" % (j, {a: now.get(a) for a in mine}))
        i, actor, payload, undo = self.last_audit("add")
        if actor != "admin":
            raise Failed("audit actor of a company rule: %s" % actor)
        j = ask("POST", "/api/dc/company", {"key": key, "on": True, "action": "challenge"})
        if j["changed"] != 0:
            raise Failed("the same switch again changed %s" % j)
        j = ask("POST", "/api/dc/company", {"key": key, "on": True, "action": "deny"})
        now = rules()
        if j["changed"] != total or j["state"]["deny"] != total or [a for a in mine if now.get(a) != "deny"]:
            raise Failed("company to deny: %s" % j)
        self.both("asn_ban", mine[0])
        j = ask("POST", "/api/dc/company", {"key": key, "on": False})
        if j["changed"] != total or j["state"]["ruled"] != 0 or rules() != before:
            raise Failed("company off: %s" % j)
        ask("POST", "/api/dc/company", {"key": "no-such-company-xyz", "on": True}, want=404)
        ask("POST", "/api/dc/ban", {"asns": []}, want=400)
        two = mine[:2]
        j = ask("POST", "/api/dc/ban", {"asns": [a[2:] for a in two], "action": "challenge", "duration": "1h", "note": "cloud"})
        got = self.sql("SELECT value, action, duration, note FROM enf_rules WHERE kind = 'asn' AND active = 1 AND note LIKE 'cloud · %'")
        if j != {"ok": True, "added": 2, "errors": []} or sorted(r[0] for r in got) != sorted(two) or {(r[1], r[2]) for r in got} != {("challenge", "1h")}:
            raise Failed("rules for chosen operators: %s; %s" % (j, got))
        srch = ask("GET", "/api/dc/search?q=" + two[0])
        if not next(a for a in srch["asns"] if a["asn"] == two[0])["rule"]:
            raise Failed("the search does not show the rule")
        j = ask("POST", "/api/dc/unban", {"asns": two + ["AS4294967295"]})
        if j != {"ok": True, "removed": 2, "errors": []} or rules() != before:
            raise Failed("removing: %s" % j)
        self.call("POST", "/api/licence", {"remove": True})
        if self.call("GET", "/api/dc")[0] != 402 or self.call("GET", "/api/graph2?m=5")[0] != 402 or self.call("POST", "/api/ipclass", {"items": []})[0] != 402:
            raise Failed("open without a licence")
        return "%s: %d operators challenged, denied, freed; two chosen operators ruled and freed" % (key, total)

    def reverse_names(self):
        """Reverse names: this client's name is looked up as the server's own resolver finds it, a deny decision for its
        domain blocks it, an allow decision lets it through, and without a licence the maps empty."""
        lic = licence("--days", "2")
        ip = base.CLIENT

        ask, until = self.ask, self.until

        def decide(key, policy):
            j = ask("POST", "/api/rdns/policy", {"key": key, "policy": policy})
            if j != {"ok": True, "key": key.lower(), "policy": policy}:
                raise Failed("decision %s %s: %s" % (key, policy, j))

        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        try:
            time.sleep(1)
            self.expect(200, "a request to be seen")
            seen = {}
            until("the name of %s was not looked up" % ip, lambda: seen.update(ask("GET", "/api/rdns/ip/" + ip)) or not seen.get("pending") or seen.clear(), 30)
            host, back = self.resolved(ip)
            if (seen["host"] or "") != host or seen["fc"] != back or seen["policy"] != "default" or (host and not host.endswith(seen["domain"])):
                raise Failed("here %s, the resolver %s %s" % (seen, host, back))
            if not seen["host"]:
                self.notes.append("reverse names: this client has no reverse name; the decisions were not tried")
                return "looked up as the resolver does: no name"
            dom, pat = seen["domain"], seen["pattern"]
            time.sleep(11)                                  # the table is kept for ten seconds
            table = ask("GET", "/api/rdns?m=60")
            mine = next((d for d in table["domains"] if d["domain"] == dom), None)
            if not mine or mine["n"] < 1 or mine["patterns"][0]["pattern"] != pat or table["coverage"]["resolved"] < 1:
                raise Failed("the table: %s" % str(table)[:400])
            rows = ask("GET", "/api/rdns/domain/" + dom)["ips"]
            if [r["ip"] for r in rows] != [ip] or rows[0]["host"] != seen["host"]:
                raise Failed("the addresses of %s: %s" % (dom, rows))
            stored = self.sql("SELECT host, fc FROM rdns_cache WHERE ip = '%s'" % ip)
            if stored != [[seen["host"], 1 if seen["fc"] else 0]]:
                raise Failed("the stored name: %s" % stored)
            # deny by domain
            decide("domain:" + dom, "deny")
            self.both("rdns_deny", ip, pat)
            self.expect(403, "denied by the name")
            i, actor, payload, undo = self.last_audit("setting")
            if actor != "admin" or payload["key"] != "rdns_policy" or payload["new"] != {"domain:" + dom: "deny"} or undo != {"op": "setting", "key": "rdns_policy", "value": payload["old"]}:
                raise Failed("audit: %s %s %s" % (actor, payload, undo))
            # the pattern's decision comes before the domain's
            decide("pat:" + pat, "allow")
            self.both("rdns_deny", ip, present=False)
            if seen["fc"]:
                self.both("rdns_allow", ip, pat)
            if ask("GET", "/api/ip/%s/profile?m=5" % ip)["rdns_allowed"] != seen["fc"]:
                raise Failed("the profile of the address does not say that its name is allowed")
            self.expect(200, "allowed by the pattern")
            if seen["fc"]:
                # after a restart the addresses of the last hour are in the map again without being seen anew
                self.must("systemctl restart serverperimeter", "restart")
                self.wait_panel()
                until("after a restart %s is not in the allow map" % ip, lambda: ip in self.in_file("rdns_allow"), 20)
                self.both("rdns_allow", ip, pat)
            time.sleep(11)
            table = ask("GET", "/api/rdns?m=60")
            mine = next(d for d in table["domains"] if d["domain"] == dom)
            if mine["policy"] != "deny" or mine["patterns"][0]["policy"] != "allow" or len(table["rules"]) != 2:
                raise Failed("the decisions in the table: %s %s" % (mine, table["rules"]))
            decide("pat:" + pat, "default")
            self.both("rdns_allow", ip, present=False)
            self.both("rdns_deny", ip, pat)
            decide("domain:" + dom, "default")
            self.both("rdns_deny", ip, present=False)
            self.expect(200, "after the decisions were taken away")
            # what is refused
            for body in ({"key": "example.org", "policy": "deny"}, {"key": "domain:", "policy": "deny"}, {"key": "domain:example.org", "policy": "block"}):
                ask("POST", "/api/rdns/policy", body, want=400)
            # without a licence nothing of the module acts
            decide("domain:" + dom, "deny")
            self.expect(403, "denied again")
            self.call("POST", "/api/licence", {"remove": True})
            if self.call("GET", "/api/rdns")[0] != 402:
                raise Failed("open without a licence")
            until("the deny map did not empty without a licence", lambda: ip not in self.in_file("rdns_deny"), 45)
            self.expect(200, "without a licence")
        finally:
            self.call("POST", "/api/licence", {"text": lic})
            for key in self.value("db.get_setting('rdns_policy')") or {}:
                self.call("POST", "/api/rdns/policy", {"key": key, "policy": "default"})
            self.call("POST", "/api/licence", {"remove": True})
        return "%s → %s (%s) as the server's resolver; deny 403, allow by pattern 200, maps empty without a licence" % (ip, seen["host"], "confirmed" if seen["fc"] else "not confirmed")

    def abuse_list(self):
        """The AbuseIPDB module against a stand-in for the service: keys and their quotas, the list into the map, a
        question from the profile of an address, the queue of new addresses, a restart, "clear all", and the licence."""
        lic = licence("--days", "2")
        me = base.CLIENT
        good, spent, refused = "good" + "a1" * 16, "spent" + "b2" * 16, "refused" + "c3" * 16
        new_bad, new_fine, new_ruled, asked = "45.155.205.77", "45.155.205.7", "45.155.205.99", "45.155.205.150"
        listed = [me, "198.18.5.1", "198.18.5.2", "10.9.9.9"]      # the last one is a protected network
        self.text("/tmp/fake_abuse.py", SERVER + FAKE_ABUSE % {"listed": json.dumps(listed), "good": good, "spent": spent})
        self.text("/etc/systemd/system/serverperimeter.service.d/abuse-test.conf", "[Service]\nEnvironment=SP_ABUSE_API=http://127.0.0.1:8099/api/v2/\n")

        ask, until = self.ask, self.until

        def calls():
            return json.loads(self.must("cat /tmp/fake_abuse.count 2>/dev/null || echo '{}'", "count"))

        try:
            self.py("db.set_setting('abuse_last_ok', 0)")
            self.must("rm -f /tmp/fake_abuse.count; setsid -f python3 /tmp/fake_abuse.py > /tmp/fake_abuse.log 2>&1; sleep 1; "
                      "systemctl daemon-reload && systemctl restart serverperimeter", "stand-in service and restart")
            self.wait_panel()
            if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
                raise Failed("licence not stored")
            # keys
            ask("POST", "/api/abuse", {"add_key": "short"}, want=400)
            ask("POST", "/api/abuse", {"add_key": spent})
            st = ask("POST", "/api/abuse", {"add_key": good})
            if [k["primary"] for k in st["keys"]] != [True, False] or not st["key_set"]:
                raise Failed("keys: %s" % st["keys"])
            i, actor, payload, undo = self.last_audit("setting")
            if actor != "admin" or payload != {"key": "abuseipdb_key", "state": "set"} or good in json.dumps(payload):
                raise Failed("audit of a key: %s %s" % (actor, payload))
            st = ask("POST", "/api/abuse", {"probe": True})
            health = {k["id"][:4]: k["health_code"] for k in st["keys"]}
            if health != {"spen": "exhausted", "good": "ok"} or st["chk_limit"] != 501000 or st["rl_limit"] != 15:
                raise Failed("after a look at the keys: %s, limits %s / %s" % (health, st["chk_limit"], st["rl_limit"]))
            # settings
            ask("POST", "/api/abuse", {"confidence": "x"}, want=400)
            st = ask("POST", "/api/abuse", {"confidence": 50, "limit": 50, "auto_check": True})
            if (st["confidence"], st["limit"], st["auto_check"]) != (50, 100, True):
                raise Failed("settings: %s" % {k: st[k] for k in ("confidence", "limit", "auto_check")})
            i, actor, payload, undo = self.last_audit("setting")
            if payload["key"] != "abuse" or undo != {"op": "setting", "key": "abuse", "value": payload["old"]}:
                raise Failed("audit of the settings: %s %s" % (payload, undo))
            # the list
            # with a key and the module on, the list is fetched without being asked for
            until("the list was not fetched on its own", lambda: ask("GET", "/api/abuse")["listed"] == 3, 30)
            st = ask("GET", "/api/abuse")
            if (st["fetched"], st["added"]) != (4, 4) or not st["last_ok"] or not st["next"] or st["next"] < time.time() + 60:
                raise Failed("the first fetch: %s" % {k: st.get(k) for k in ("fetched", "added", "last_ok", "next", "last_err")})
            time.sleep(4)                                   # the looks at the keys started by "add key" are over
            before = calls()
            st = ask("POST", "/api/abuse", {"refresh": True})
            after = calls()
            if not st["ok"] or (st["fetched"], st["added"], st["listed"]) != (4, 0, 3) or after.get("blacklist:good", 0) != before.get("blacklist:good", 0) + 1:
                raise Failed("fetch: %s; calls %s → %s" % ({k: st.get(k) for k in ("ok", "err", "fetched", "added", "listed")}, before, after))
            if "confidenceMinimum=50" not in after["last"] or "limit=100" not in after["last"]:
                raise Failed("what was asked for: %s" % after["last"])
            self.both("abuse", me, "abuse")
            self.both("abuse", "10.9.9.9", present=False)
            self.expect(403, "on the list")
            rows = ask("GET", "/api/abuse/list")
            if sorted(r["ip"] for r in rows) != sorted(listed) or [r["in_map"] for r in rows if r["ip"] == "10.9.9.9"] != [False] or {r["src"] for r in rows} != {"list"}:
                raise Failed("the list: %s" % rows)
            if len(ask("GET", "/api/abuse/list?q=198.18")) != 2 or len(ask("GET", "/api/abuse/list?q=zz&limit=1")) != 1:
                raise Failed("search in the list")
            sc = ask("POST", "/api/abuse/scores", {"ips": [me, "203.0.113.200"]})
            if list(sc) != [me] or sc[me][0] != 100 or sc[me][4] != "list":
                raise Failed("scores: %s" % sc)
            until("the denied request does not show", lambda: ask("GET", "/api/abuse/hits")["total"] >= 1, 15)
            if ask("GET", "/api/abuse/hits")["ips"][0]["ip"] != me:
                raise Failed("hits: %s" % ask("GET", "/api/abuse/hits"))
            # the profile of an address asks too: an answer above the threshold denies it, a refusal is shown
            got = ask("GET", "/api/ip/%s/profile?m=5" % asked)
            if got["abuse"]["score"] != 90 or got["abuse"]["reports"] != 12:
                raise Failed("asked from the profile: %s" % got["abuse"])
            until("an answer above the threshold did not reach the map", lambda: asked in self.running("abuse"), 10)
            until("nor its file, which is written once a minute", lambda: asked in self.in_file("abuse"), 75)
            got = ask("GET", "/api/ip/45.155.205.250/profile?m=5")
            if got["abuse"]["score"] is not None or "422" not in got["abuse"]["err"]:
                raise Failed("a refusal of the service in the profile: %s" % got["abuse"])
            # new addresses: one is asked about and denied, one asked about and left alone, one has a rule already
            self.add(kind="ip", value=new_ruled, duration="1h", note="gwt abuse")
            n = calls().get("check:good", 0)
            self.log([{"ip": i, "host": "a.test", "uri": "/gwt-new"} for i in (new_bad, new_fine, new_ruled, "10.1.1.1")])
            until("the new addresses were not asked about", lambda: len(self.sql("SELECT ip FROM abuse_checks WHERE ip IN ('%s','%s')" % (new_bad, new_fine))) == 2, 20)
            st = ask("GET", "/api/abuse")
            if new_bad not in self.running("abuse") or new_fine in self.running("abuse") or calls().get("check:good", 0) != n + 2 or st["chk_used"] != 2 or st["chk_banned"] < 1:
                raise Failed("the queue: asked %s, used %s, denied %s" % (calls().get("check:good", 0) - n, st["chk_used"], st["chk_banned"]))
            sk = ask("GET", "/api/abuse/skipped")
            if [(r["ip"], r["why_code"]) for r in sk["rows"]] != [(new_ruled, "ban")]:
                raise Failed("not asked about: %s" % sk)
            if {r["ip"] for r in ask("GET", "/api/abuse/list?src=check")} != {new_bad, asked}:
                raise Failed("denied by an answer: %s" % ask("GET", "/api/abuse/list?src=check"))
            # a restart: the map comes back from the table, the quotas are remembered, no call is spent
            n = calls()
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(6)
            st = ask("GET", "/api/abuse")
            if st["listed"] != 5 or st["rl_limit"] != 15 or calls() != n:
                raise Failed("after a restart: listed %s, list quota %s, calls %s → %s" % (st["listed"], st["rl_limit"], n, calls()))
            self.both("abuse", me, "abuse")
            self.both("abuse", new_bad, "abuse")
            # the licence
            self.call("POST", "/api/licence", {"remove": True})
            if self.call("GET", "/api/abuse")[0] != 402:
                raise Failed("open without a licence")
            until("the map did not empty without a licence", lambda: not self.in_file("abuse"), 20)
            self.expect(200, "without a licence")
            self.call("POST", "/api/licence", {"text": lic})
            until("the map did not come back with the licence", lambda: me in self.in_file("abuse"), 20)
            self.expect(403, "with the licence again")
            # clear all
            j = ask("POST", "/api/abuse/clear", {})
            # the answers are kept, and an address whose answer is above the threshold stays denied; what came from
            # the list is gone
            if not j["ok"] or j["cleared"] != 6 or j["listed"] != 2 or set(self.in_file("abuse")) != {asked, new_bad} or set(self.running("abuse")) != {asked, new_bad}:
                raise Failed("clear all: %s; file %s" % ({k: j.get(k) for k in ("ok", "cleared", "listed")}, self.in_file("abuse")))
            if self.last_audit("abuse_clear")[1] != "admin":
                raise Failed("audit of clear all")
            self.expect(200, "after clear all")
            if ask("GET", "/api/abuse/hits")["total"] != 0:
                raise Failed("hits from before clear all still show")
            st = ask("POST", "/api/abuse", {"del_key": st["keys"][0]["id"]})
            if len(st["keys"]) != 1 or not st["keys"][0]["primary"]:
                raise Failed("after removing a key: %s" % st["keys"])
        finally:
            self.clean()
            self.py("c = db.conn(); c.execute('DELETE FROM abuse_ips'); c.execute('DELETE FROM abuse_checks'); "
                    "[db.set_setting(k, v) for k, v in (('abuseipdb_key', ''), ('abuseipdb_keys', []), ('abuse', {}), ('abuse_kq', {}), ('abuse_last_ok', 0))]")
            self.sh("pkill -f '[f]ake_abuse.py'; rm -f /etc/systemd/system/serverperimeter.service.d/abuse-test.conf /tmp/fake_abuse.*; systemctl daemon-reload; systemctl restart serverperimeter")
            self.wait_panel()
            self.call("POST", "/api/licence", {"remove": True})
        return "two keys (one spent); 3 of 4 listed addresses denied, the protected one left out; one asked about from its profile; 2 new addresses asked about, 1 denied; restart, licence, clear all"

    def threat_lists(self):
        """The threat lists, fetched from a stand-in: read and cleaned, into feed.map, switched between deny and mark, a
        suspiciously small list refused, what they say of one address, licence."""
        lic = licence("--days", "2")
        me = base.CLIENT
        names = "spamhaus_drop spamhaus_edrop firehol_level1 firehol_level2 firehol_level3 tor_exit et_compromised x4b_datacenter x4b_vpn x4b_hosting_asn".split()
        wipe = "cd /opt/serverperimeter/feedcache 2>/dev/null && rm -f %s; true" % " ".join(n + ".txt" for n in names)
        self.text("/tmp/fake_feeds.py", SERVER + FAKE_FEEDS % {"me": me})
        self.text("/etc/systemd/system/serverperimeter.service.d/feeds-test.conf", "[Service]\nEnvironment=SP_FEEDS_FROM=http://127.0.0.1:8098\n")

        ask, until = self.ask, self.until

        def one(j, name):
            return next(f for f in j["feeds"] if f["name"] == name)
        try:
            self.py("db.set_setting('feeds_state', {}); db.set_setting('feeds', {})")
            self.must(wipe + "; rm -f /tmp/fake_feeds.count /tmp/fake_feeds.small; setsid -f python3 /tmp/fake_feeds.py > /tmp/fake_feeds.log 2>&1; sleep 1; "
                      "systemctl daemon-reload && systemctl restart serverperimeter", "stand-in and restart")
            self.wait_panel()
            if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
                raise Failed("licence not stored")
            # the first pass: every list is asked for once
            until("the lists were not fetched", lambda: one(ask("GET", "/api/feeds"), "tor_exit")["loaded"] and ask("GET", "/api/feeds")["map_entries"] >= 203, 40)
            j = ask("GET", "/api/feeds")
            drop, fire, dc = one(j, "spamhaus_drop"), one(j, "firehol_level1"), one(j, "x4b_datacenter")
            if (drop["count"], drop["raw"], drop["dropped"], drop["kind"], drop["last_err"]) != (3, 4, 1, "deny", None) or fire["count"] != 200 or dc["loaded"] or dc["last_err"] != "HTTP 404" or j["map_entries"] != 203 or not j["map_ok"]:
                raise Failed("after the first pass: %s | %s | %s | map %s" % (drop, fire["count"], dc["last_err"], j["map_entries"]))
            count = json.loads(self.must("cat /tmp/fake_feeds.count", "count"))
            if count.get("spamhaus_drop/0") != 1 or count.get("spamhaus_drop/1") != 1 or count.get("firehol_level1/0") != 1:
                raise Failed("how often the lists were asked for: %s" % count)
            self.both("feed", me, "spamhaus_drop")
            self.both("feed", "45.155.207.0/24", "spamhaus_drop")
            self.both("feed", "10.0.0.0/8", present=False)
            self.both("feed", "45.155.206.1", present=False)        # Tor only marks unless set to deny
            self.expect(403, "on a list")
            # what the lists say of an address
            got, tor = ask("GET", "/api/feeds/enrich/" + me), ask("GET", "/api/feeds/enrich/45.155.206.1")
            if got["feeds"] != ["spamhaus_drop"] or got["tor"] or tor["tor"] is not True or ask("GET", "/api/feeds/enrich/45.155.208.7")["feeds"] != ["firehol_level1"]:
                raise Failed("what the lists say: %s | %s" % (got, tor))
            # mark only, then deny again; Tor to deny
            j = ask("POST", "/api/feeds", {"name": "spamhaus_drop", "kind": "tag"})
            if one(j, "spamhaus_drop")["kind"] != "tag" or not j["map_pending"] or not j["ok"]:
                raise Failed("to mark: %s" % one(j, "spamhaus_drop"))
            i, actor, payload, undo = self.last_audit("setting")
            if actor != "admin" or payload["key"] != "feeds" or payload["new"]["spamhaus_drop"] != {"enabled": True, "kind": "tag"} or undo != {"op": "setting", "key": "feeds", "value": payload["old"]}:
                raise Failed("audit: %s %s" % (actor, undo))
            until("the map kept a list that only marks", lambda: me not in self.in_file("feed"), 15)
            self.both("feed", me, present=False)
            self.expect(200, "marked only")
            ask("POST", "/api/feeds", {"feeds": [{"name": "spamhaus_drop", "kind": "deny"}, {"name": "tor_exit", "kind": "deny"}, {"name": "firehol_level2", "enabled": "off"}]})
            until("the map did not follow", lambda: self.in_file("feed").get("45.155.206.1") == "tor_exit" and me in self.in_file("feed"), 15)
            self.expect(403, "denied again")
            if one(ask("GET", "/api/feeds"), "firehol_level2")["enabled"]:
                raise Failed("a list switched off is still on")
            ask("POST", "/api/feeds", {"name": "x4b_vpn", "kind": "deny"}, want=400)
            ask("POST", "/api/feeds", {"name": "nonesuch", "enabled": False}, want=400)
            ask("POST", "/api/feeds", {"refresh": "nonesuch"}, want=400)
            # a list that shrank to a hundredth is not taken
            self.must("touch /tmp/fake_feeds.small", "small list")
            j = ask("POST", "/api/feeds", {"refresh": "firehol_level1"})
            fire = one(j, "firehol_level1")
            if j["ok"] or j["refreshed"] != {"firehol_level1": False} or fire["count"] != 200 or "200 → 2" not in (fire["last_err"] or ""):
                raise Failed("a tiny list: %s %s" % (j["refreshed"], fire))
            self.must("rm -f /tmp/fake_feeds.small", "normal list")
            j = ask("POST", "/api/feeds", {"refresh": True})
            if j["refreshed"].get("spamhaus_drop") is not True or j["refreshed"].get("firehol_level1") is not True or j["refreshed"].get("x4b_vpn") is not False or "firehol_level2" in j["refreshed"] or j["ok"]:
                raise Failed("fetch now of all: %s" % j["refreshed"])
            before = j["map_ts"]
            until("the map was not written again after a fetch on request", lambda: ask("GET", "/api/feeds")["map_ts"] > before, 15)
            # the licence
            self.call("POST", "/api/licence", {"remove": True})
            if self.call("GET", "/api/feeds")[0] != 402:
                raise Failed("open without a licence")
            until("the map did not empty without a licence", lambda: not self.in_file("feed"), 20)
            self.expect(200, "without a licence")
            self.call("POST", "/api/licence", {"text": lic})
            until("the map did not come back with the licence", lambda: me in self.in_file("feed"), 20)
            self.both("feed", me, "spamhaus_drop")
            # a restart: the lists are read from the files, nothing is fetched
            count = json.loads(self.must("cat /tmp/fake_feeds.count", "count"))
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(5)
            j = ask("GET", "/api/feeds")
            if one(j, "firehol_level1")["count"] != 200 or j["map_entries"] != 204 or json.loads(self.must("cat /tmp/fake_feeds.count", "count")) != count:
                raise Failed("after a restart: %s entries, calls %s" % (j["map_entries"], self.must("cat /tmp/fake_feeds.count", "count")))
            self.both("feed", me, "spamhaus_drop")
        finally:
            self.call("POST", "/api/licence", {"remove": True})
            self.py("db.set_setting('feeds_state', {}); db.set_setting('feeds', {})")
            self.sh("pkill -f '[f]ake_feeds.py'; rm -f /etc/systemd/system/serverperimeter.service.d/feeds-test.conf /tmp/fake_feeds.*; " + wipe + "; systemctl daemon-reload; systemctl restart serverperimeter")
            self.wait_panel()
            until("the map was not emptied at the end", lambda: me not in self.in_file("feed"), 30)
        return "10 lists asked for once each; 3 of 4 entries kept, into feed.map; mark / deny switched; a list shrunk to 2 of 200 refused; restart and licence"

    def google_crawlers(self):
        """Google's address lists, fetched from a stand-in: into the two maps, a forged Googlebot denied and one from a
        listed address let through, a look at one address, a failed fetch keeping the last copy, the licence."""
        lic = licence("--days", "2")
        me = base.CLIENT
        bot = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
        self.text("/tmp/fake_google.py", SERVER + FAKE_GOOGLE % {"me": me})
        self.text("/etc/systemd/system/serverperimeter.service.d/google-test.conf", "[Service]\nEnvironment=SP_GOOGLE_FROM=http://127.0.0.1:8097\n")

        ask, until = self.ask, self.until

        def count():
            return json.loads(self.must("cat /tmp/fake_google.count 2>/dev/null || echo '{}'", "count"))
        try:
            self.must("cp -p /opt/serverperimeter/googleips.json /tmp/googleips.keep 2>/dev/null; rm -f /tmp/fake_google.count /tmp/fake_google.mode; "
                      "setsid -f python3 /tmp/fake_google.py > /tmp/fake_google.log 2>&1; sleep 1; systemctl daemon-reload && systemctl restart serverperimeter", "stand-in and restart")
            self.wait_panel()
            if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
                raise Failed("licence not stored")
            # a fetch on request: the five lists, the two maps
            j = ask("POST", "/api/google/refresh", {})
            sizes = {"common-crawlers": 2, "special-crawlers": 2, "user-triggered-fetchers": 1, "user-triggered-fetchers-google": 1, "user-triggered-agents": 1}
            if not j["ok"] or j["lists"] != sizes or j["updated"] < time.time() - 60:
                raise Failed("fetch: %s" % j)
            i, actor, payload, undo = self.last_audit("google.refresh")
            if actor != "admin" or payload != {"ok": True}:
                raise Failed("audit: %s %s" % (actor, payload))
            want = {"192.0.2.0/24": "common-crawlers", "2001:db8:1::/64": "common-crawlers", "198.51.100.8/29": "special-crawlers", "198.51.100.64/27": "user-triggered-fetchers",
                    "198.51.100.128/27": "user-triggered-fetchers-google", "198.51.100.200/32": "user-triggered-agents"}
            ua = self.in_file("google_ua")
            if self.in_file("google_ok") != want or self.running("google_ok") != want or list(ua.values()) != ["google"] or "Googlebot" not in list(ua)[0]:
                raise Failed("the maps: %s | %s" % (self.in_file("google_ok"), ua))
            screen = ask("GET", "/api/google?m=5")
            if [(l["key"], l["prefixes"], l["v4"]) for l in screen["lists"]][0] != ("common-crawlers", 2, 1) or not screen["layers"]["pos_fake"]:
                raise Failed("the screen: %s %s" % (screen["lists"], screen["layers"]))
            # a Googlebot user agent from an address that is not Google's
            self.expect(200, "an ordinary visitor")
            forged = 403 if screen["layers"]["fake"] else 200
            self.expect(forged, "a forged Googlebot", headers=bot)
            if forged == 200:
                self.notes.append("google: the \"forged Google\" layer is off on this installation; the denial was not tried")
            else:
                until("the forged request does not show on the screen", lambda: ask("GET", "/api/google?m=5")["fake_blocked"] >= 1, 15)
                screen = ask("GET", "/api/google?m=5")
                if screen["fakes"][0]["ip"] != me or screen["fakes"][0]["acts"].get("gfake", 0) < 1 or screen["ver"] != 0:
                    raise Failed("the forged request on the screen: %s" % screen["fakes"][:1])
            # the same from a listed address
            self.must("echo me > /tmp/fake_google.mode", "mode")
            if not ask("POST", "/api/google/refresh", {})["ok"] or self.in_file("google_ok").get(me + "/32") != "common-crawlers":
                raise Failed("this client did not get onto the list: %s" % self.in_file("google_ok"))
            self.expect(200, "Googlebot from a listed address", headers=bot)
            until("the requests do not show on the screen", lambda: ask("GET", "/api/google?m=5")["ver"] >= 1, 15)
            screen = ask("GET", "/api/google?m=5")
            # (the screen judges by the lists as they are now: the earlier request counts as Google's too)
            if screen["ips"][0]["ip"] != me or screen["ips"][0]["list"] != "list:common-crawlers" or screen["fake"] != 0:
                raise Failed("the screen after both: ver %s fake %s %s %s" % (screen["ver"], screen["fake"], screen["ips"][:1], screen["fakes"][:1]))
            # a look at one address
            c = ask("GET", "/api/google/check?ip=" + me)
            if [h["prefix"] for h in c["lists"]] != [me + "/32"] or c["verdict_code"] != "google" or not c["rdns"]:
                raise Failed("a look at this client: %s" % c)
            c = ask("GET", "/api/google/check?ip=8.8.8.8")
            if c["lists"] or c["verdict_code"] != "not_google" or c["rdns"] != "dns.google" or not c["fcrdns"] or c["rdns_google"]:
                raise Failed("a look at 8.8.8.8: %s" % c)
            ask("GET", "/api/google/check?ip=nonsense", want=400)
            # a list that cannot be fetched keeps its last copy
            self.must("echo me gone > /tmp/fake_google.mode", "mode")
            j = ask("POST", "/api/google/refresh", {})
            if not j["ok"] or j["lists"]["special-crawlers"] != 2 or self.in_file("google_ok").get("198.51.100.8/29") != "special-crawlers":
                raise Failed("after a failed fetch of one list: %s" % j)
            # the licence: without it neither layer acts
            self.call("POST", "/api/licence", {"remove": True})
            if self.call("GET", "/api/google")[0] != 402:
                raise Failed("open without a licence")
            until("the maps did not empty without a licence", lambda: not self.in_file("google_ok") and not self.in_file("google_ua"), 20)
            self.must("rm -f /tmp/fake_google.mode", "mode")
            self.expect(200, "a Googlebot user agent without the module", headers=bot)
            self.call("POST", "/api/licence", {"text": lic})
            until("the maps did not come back with the licence", lambda: len(self.in_file("google_ok")) == 7 and self.in_file("google_ua"), 20)
            # a restart: from the file, without a fetch
            n = count()
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(5)
            if count() != n or len(self.in_file("google_ok")) != 7 or len(self.running("google_ok")) != 7:
                raise Failed("after a restart: calls %s → %s, %d entries" % (n, count(), len(self.in_file("google_ok"))))
        finally:
            self.sh("pkill -f '[f]ake_google.py'; rm -f /etc/systemd/system/serverperimeter.service.d/google-test.conf /tmp/fake_google.*; "
                    "[ -f /tmp/googleips.keep ] && mv /tmp/googleips.keep /opt/serverperimeter/googleips.json; systemctl daemon-reload; systemctl restart serverperimeter")
            self.wait_panel()
            self.call("POST", "/api/licence", {"text": lic})
            time.sleep(4)
            self.call("POST", "/api/licence", {"remove": True})
        return "5 lists into google_ok.map; forged Googlebot %s, listed one let through; one address looked at; a failed fetch kept the last copy; licence and restart" % ("denied" if forged == 403 else "not tried")

    def bot_verification(self):
        """Crawler verification: a published list fetched on request, a claim checked by reverse name, a rule for a forged
        bot, a claim judged by the list alone, and the queue seen from the bot screen."""
        me, other = base.CLIENT, "203.0.113.9"
        google = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
        self.text("/tmp/fake_botfeeds.py", SERVER + FAKE_BOTFEEDS % {"me": me})
        self.text("/etc/systemd/system/serverperimeter.service.d/bots-test.conf", "[Service]\nEnvironment=SP_BOTFEEDS_FROM=http://127.0.0.1:8096\n")

        panel, until = self.ask, self.until

        def fake_rules(ip):
            return [r for r in self.api("GET", "/api/bans?all=1") if r["value"] == ip and (r["note"] or "").startswith("sahte ")]
        try:
            self.must("cp -p /opt/serverperimeter/botfeeds.json /tmp/botfeeds.keep 2>/dev/null; rm -f /tmp/fake_botfeeds.count; "
                      "setsid -f python3 /tmp/fake_botfeeds.py > /tmp/fake_botfeeds.log 2>&1; sleep 1", "stand-in")
            self.py("db.conn().execute(\"DELETE FROM bot_rdns WHERE ip IN ('%s', '8.8.8.8')\")" % me)
            self.must("systemctl daemon-reload && systemctl restart serverperimeter", "restart")
            self.wait_panel()
            # a list fetched on request from the bot screen; one that cannot be fetched keeps its copy
            before = json.loads(self.must("cat /opt/serverperimeter/botfeeds.json", "list file"))
            j = panel("POST", "/api/bots/feeds", {"name": "OpenAI"})
            if not j.get("ok"):
                raise Failed("fetch now: %s" % j)
            until("the list file did not change", lambda: json.loads(self.must("cat /opt/serverperimeter/botfeeds.json", "list file"))["feeds"].get("OpenAI") == [me + "/32", "2001:db8:77::/48"], 20)
            now = json.loads(self.must("cat /opt/serverperimeter/botfeeds.json", "list file"))
            m = now["meta"]["OpenAI"]
            if m["err"] is not None or m["n"] != 2 or m["created"] != "2026-12-25T00:00:00.000000" or now["feeds"].get("Googlebot") != before["feeds"].get("Googlebot"):
                raise Failed("the list file: %s" % m)
            until("the bot screen does not show the new list", lambda: next(f for f in panel("GET", "/api/bots/feeds") if f["name"] == "OpenAI")["n"] == 2, 45)
            j = panel("POST", "/api/bots/feeds", {"name": "Bingbot"})
            until("a failed fetch is not noted", lambda: "404" in str(json.loads(self.must("cat /opt/serverperimeter/botfeeds.json", "list file"))["meta"].get("Bingbot", {}).get("err")), 20)
            if json.loads(self.must("cat /opt/serverperimeter/botfeeds.json", "list file"))["feeds"].get("Bingbot") != before["feeds"].get("Bingbot"):
                raise Failed("a list that could not be fetched lost its copy")
            # a forged Googlebot: checked by its reverse name, and denied for a day
            j = panel("POST", "/api/bots/settings", {"auto_ban_fake": True})
            if not j.get("auto_ban_fake") and not (j.get("settings") or {}).get("auto_ban_fake"):
                raise Failed("the setting: %s" % str(j)[:200])
            base.request("a.test", "/?claims-google", headers=google)
            until("the claim was not checked", lambda: self.sql("SELECT claimed, host, fcrdns FROM bot_rdns WHERE ip = '%s'" % me), 20)
            row = self.sql("SELECT claimed, host, fcrdns FROM bot_rdns WHERE ip = '%s'" % me)[0]
            if row[0] != "Googlebot" or (row[1], bool(row[2])) != self.resolved(me):
                raise Failed("the stored answer %s, the server's resolver %s" % (row, self.resolved(me)))
            r = until("nothing was done about a forged bot", lambda: fake_rules(me), 20)[0]
            if r["action"] != "deny" or r["duration"] != "24h" or r["created_by"] != "bots" or (row[1] or "yok") not in r["note"]:
                raise Failed("the rule for the forged bot: %s" % r)
            self.both("ban", me)
            # a second one, with a name that is confirmed but not Google's crawler; the queue as the bot screen shows it
            self.log([{"ip": "8.8.8.8", "host": "a.test", "uri": "/", "ua": google["User-Agent"]}])
            until("a claim of another address was not checked", lambda: self.sql("SELECT host, fcrdns FROM bot_rdns WHERE ip = '8.8.8.8'") == [["dns.google", 1]], 20)
            time.sleep(4)
            q = panel("GET", "/api/bots/queue")
            if q["fake_1h"] < 2 or q["checks_1h"] != q["fake_1h"] + q["ok_1h"] or q["cache"] < 2 or q["workers"] != 4 or q["pending"] != 0 or [b["bot"] for b in q["by_bot_1h"]] != ["Googlebot"] or q["avg_ms"] is None:
                raise Failed("the queue: %s" % q)
            # a bot that publishes a list and no names: judged by the list alone
            for r in fake_rules(me):                          # an address with a rule is not in the list looked at below
                self.api("POST", "/api/unban", {"id": r["id"]})
            gpt = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"
            base.request("a.test", "/?claims-openai", headers={"User-Agent": gpt})
            self.log([{"ip": other, "host": "a.test", "uri": "/", "ua": gpt}])
            shown = lambda ip: next((r["bot"] for r in panel("GET", "/api/stats?m=5")["ips"] if r["ip"] == ip), None)
            for ip, good in ((me, True),):                    # the other one gets a rule at once and leaves the list
                until("by the list %s should be %s: %s" % (ip, good, shown(ip)), lambda: shown(ip) == {"claimed": "OpenAI", "verified": good}, 20)
            until("nothing was done about an address that is not on the list", lambda: fake_rules(other), 20)
            # a restart: the answers are read back, nothing is asked again and no list is fetched
            n = self.must("cat /tmp/fake_botfeeds.count", "count")
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            base.request("a.test", "/?claims-google-again", headers=google)
            time.sleep(5)
            st = panel("GET", "/api/bots/queue")
            if st["cache"] < 2 or st["checks_1h"] != 0 or self.must("cat /tmp/fake_botfeeds.count", "count") != n:
                raise Failed("after a restart: %s" % st)
        finally:
            for ip in (me, "8.8.8.8", other):
                for r in fake_rules(ip):
                    self.api("POST", "/api/unban", {"id": r["id"]})
            self.call("POST", "/api/bots/settings", {"auto_ban_fake": False})
            self.sh("pkill -f '[f]ake_botfeeds.py'; rm -f /etc/systemd/system/serverperimeter.service.d/bots-test.conf /tmp/fake_botfeeds.*; "
                    "[ -f /tmp/botfeeds.keep ] && mv /tmp/botfeeds.keep /opt/serverperimeter/botfeeds.json; systemctl daemon-reload; systemctl restart serverperimeter")
            self.wait_panel()
        return "a list fetched on request; %s → %s checked as the server's resolver does; forged bots denied, by name and by list; queue and restart" % (me, row[1])

    def traps(self):
        """The trap paths, the hidden link and the reports: a trapped address denied, a trap of one's own, a site that
        really has the file left out, the link, a report sent once to a stand-in, a restart, and the licence."""
        lic = licence("--days", "2")
        me, done = base.CLIENT, []
        self.text("/tmp/fake_report.py", SERVER + FAKE_REPORT)
        self.text("/etc/systemd/system/serverperimeter.service.d/traps-test.conf", "[Service]\nEnvironment=SP_ABUSE_API=http://127.0.0.1:8097/api/v2/\n")
        keep = self.py("import json; print(json.dumps([db.get_setting(k) for k in ('feeds_traps', 'feeds_abusereport', 'abuseipdb_key')]))").splitlines()[-1]

        ask, until = self.ask, self.until

        def hits(trap):
            return self.sql("SELECT banned, err, host, path FROM feed_trap_hits WHERE ip = '%s' AND trap = '%s' ORDER BY id" % (me, trap))

        def rules():
            return [r for r in self.api("GET", "/api/bans?all=1") if r["value"] == me and r["created_by"] == "honeypot"]

        def unrule():
            for r in rules():
                self.api("POST", "/api/unban", {"id": r["id"]})

        def reports():
            rc, out = self.sh("cat /tmp/fake_report.log 2>/dev/null")
            return [json.loads(ln) for ln in out.splitlines() if ln.strip()]
        try:
            self.py("c = db.conn(); c.execute(\"DELETE FROM feed_trap_hits WHERE ip = '%s'\"); c.execute(\"DELETE FROM feed_reports WHERE ip = '%s'\"); "
                    "db.set_setting('feeds_traps', None); db.set_setting('feeds_abusereport', None); db.set_setting('abuseipdb_key', '')" % (me, me))
            self.must("rm -f /tmp/fake_report.log; setsid -f python3 /tmp/fake_report.py > /tmp/fake_report.out 2>&1; sleep 1; "
                      "systemctl daemon-reload && systemctl restart serverperimeter", "stand-in and restart")
            self.wait_panel()
            if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
                raise Failed("licence not stored")
            # the map as it is at first
            until("trap.map was not written", lambda: ask("GET", "/api/feeds/traps")["map_entries"] == 8 and len(self.running("trap")) == 8, 30)
            j = ask("GET", "/api/feeds/traps")
            if not j["map_ok"] or len(j["paths"]) != 8 or len(self.in_file("trap")) != 8 or j["auto_ban"] != {"enabled": True, "duration": "idle7d"}:
                raise Failed("the traps at the start: %s" % str(j)[:300])
            # a trapped address: refused by HAProxy, noted and denied here
            r = base.request("a.test", "/app/.env")
            if r.status != 403:
                raise Failed("/.env answered %d" % r.status)
            until("the hit was not noted", lambda: hits("env"), 20)
            h = hits("env")[0]
            if h[0] != 1 or h[1] is not None or h[2] != "a.test" or h[3] != "/app/.env":
                raise Failed("the hit: %s" % h)
            rule = rules()
            if len(rule) != 1 or rule[0]["action"] != "deny" or rule[0]["note"] != "tuzak:env" or rule[0]["duration"] != "idle7d":
                raise Failed("the rule of the trapped address: %s" % rule)
            self.both("ban", me)
            unrule()
            done.append("a trapped address denied")
            # a trap of one's own; one HAProxy would not take is refused
            paths = j["paths"]
            st, bad = self.call("POST", "/api/feeds/traps", {"paths": paths + [{"pattern": "/a(b"}]})
            st2, bad2 = self.call("POST", "/api/feeds/traps", {"paths": paths + [{"pattern": "no-slash"}]})
            if (st, st2) != (400, 400) or "geçersiz" not in bad["err"] or "'/'" not in bad2["err"]:
                raise Failed("bad traps: %d %s, %d %s" % (st, bad, st2, bad2))
            j = ask("POST", "/api/feeds/traps", {"paths": paths + [{"pattern": r"/gizli-yedek\.zip", "note": "gwt"}, {"pattern": "/only-here", "host": "b.test"}], "auto_ban": {"duration": "1h"}})
            ids = [p["id"] for p in j["paths"]]
            if ids[-2:] != ["gizli-yedek-zip", "only-here"] or j["map_entries"] != 10 or j["auto_ban"]["duration"] != "1h" or not j["paths"][-1]["active"]:
                raise Failed("after adding: %s" % str(j["paths"][-2:]))
            self.both("trap", r"^[^/]*/gizli-yedek\.zip", "gizli-yedek-zip")
            self.both("trap", r"^(?:www\.)?b\.test(?::\d+)?/only-here", "only-here")
            i, actor, payload, undo = self.last_audit("setting")
            if payload["key"] != "feeds_traps" or undo["op"] != "setting" or len(payload["new"]["paths"]) != 10:
                raise Failed("audit: %s" % str(payload)[:200])
            if base.request("a.test", "/only-here").status == 403 or base.request("b.test", "/only-here").status != 403:
                raise Failed("a trap of one site is not held to that site")
            until("the hit on the new trap was not noted", lambda: hits("only-here"), 20)
            unrule()
            done.append("own traps")
            # a site that really has the file is left out of the trap
            root = self.docroot("a.test") if ask("GET", "/api/feeds/traps")["docroots"] else ""
            if root:
                self.must("touch %s/admin.php" % root, "file")
                try:
                    j = ask("POST", "/api/feeds/traps", {})
                    p = next(p for p in j["paths"] if p["id"] == "admin-php")
                    if p["excluded_hosts"] != ["a.test"] or not any(k.startswith("^(?!(?:(?:www\\.)?a\\.test)") for k in self.running("trap")):
                        raise Failed("a site with the file: %s, %s" % (p, list(self.running("trap"))))
                    base.request("a.test", "/admin.php?x=1")           # the web server may refuse the file itself: judged by the hits
                    if base.request("b.test", "/admin.php?x=1").status != 403:
                        raise Failed("the site without admin.php is not trapped")
                    until("the hit on admin.php was not noted", lambda: hits("admin-php"), 20)
                    time.sleep(2)
                    if [h[2] for h in hits("admin-php")] != ["b.test"]:
                        raise Failed("the site with admin.php is trapped: %s" % hits("admin-php"))
                finally:
                    self.must("rm -f %s/admin.php" % root, "file")
                    unrule()
                ask("POST", "/api/feeds/traps", {})
                done.append("a site with the file left out")
            # the hidden link
            s = ask("GET", "/api/feeds/trap-snippet")
            if s["url"] != "/__hpm/t/" + s["token"] or s["url"] not in s["html"] or len(s["token"]) != 16:
                raise Failed("the snippet: %s" % s)
            wrong = base.request("a.test", "/__hpm/t/" + "x" * 16)
            time.sleep(2)
            if wrong.status != 404 or hits("link"):
                raise Failed("a wrong token: %d, %s" % (wrong.status, hits("link")))
            r = base.request("a.test", s["url"])
            if r.status != 404 or "Not Found" not in r.body or r.headers.get("x-robots-tag") != "noindex, nofollow":
                raise Failed("the link answered %d %s" % (r.status, r.body[:80]))
            until("the link was not noted", lambda: hits("link"), 20)
            if hits("link")[0][2] != "a.test":
                raise Failed("the link's hit: %s" % hits("link"))
            unrule()
            done.append("the hidden link")
            # the reports: not without a key; with one, each address once
            st, j = self.call("POST", "/api/feeds/abusereport", {"enabled": True})
            if st != 400 or "anahtar" not in j["err"]:
                raise Failed("reports without a key: %d %s" % (st, j))
            self.py("db.set_setting('abuseipdb_key', 'k' * 80)")
            j = ask("GET", "/api/feeds/abusereport")
            if j["enabled"] or j["pending"] < 1 or not j["key_set"] or j["min_score"] != 60 or len(j["signals"]) != 8:
                raise Failed("the report screen: %s" % str(j)[:300])
            j = ask("POST", "/api/feeds/abusereport", {"enabled": True, "daily_cap": 9, "categories": {"trap": [21, 15, 15]}})
            if not j["enabled"] or j["daily_cap"] != 9 or j["categories"]["trap"] != [15, 21]:
                raise Failed("the report settings: %s" % str(j)[:300])
            until("no report was sent", lambda: reports(), 20)
            time.sleep(3)
            sent = reports()
            j = ask("GET", "/api/feeds/abusereport")
            if len(sent) != 1 or sent[0]["ip"] != me or sent[0]["key"] != "k" * 80 or not sent[0]["comment"].startswith("Blocked by HAProxy WAF. Signals: ") or "hidden bot-trap link" not in sent[0]["comment"] or "19" not in sent[0]["categories"].split(","):
                raise Failed("what was reported: %s" % sent)
            if j["sent_today"] != 1 or j["pending"] != 0 or j["log"][0]["ip"] != me or not j["log"][0]["ok"] or j["log"][0]["confidence"] != 77:
                raise Failed("the report log: %s" % str(j)[:300])
            base.request("b.test", "/app/.env")                  # trapped again within the day: not reported twice
            until("the second hit was not noted", lambda: len(hits("env")) == 2, 20)
            self.call("POST", "/api/feeds/abusereport", {"daily_cap": 10})
            time.sleep(4)
            if len(reports()) != 1 or ask("GET", "/api/feeds/abusereport")["pending"] != 0:
                raise Failed("reported twice in a day: %s" % reports())
            unrule()
            done.append("one report")
            # a restart: the map is back without a request; without a licence it is empty
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            until("trap.map is not back after a restart", lambda: ask("GET", "/api/feeds/traps")["map_entries"] == 10 and len(self.running("trap")) == 10, 30)
            self.call("POST", "/api/licence", {"remove": True})
            until("trap.map is kept without a licence", lambda: not self.running("trap") and not self.in_file("trap"), 30)
            if self.call("GET", "/api/feeds/traps")[0] != 402 or base.request("a.test", "/app/.env").status == 403:
                raise Failed("without a licence the traps still work")
            self.call("POST", "/api/licence", {"text": lic})
            until("trap.map is not back with the licence", lambda: len(self.running("trap")) == 10, 30)
        finally:
            unrule()
            self.py("import json; [db.set_setting(k, v) for k, v in zip(('feeds_traps', 'feeds_abusereport', 'abuseipdb_key'), json.loads(%r))]" % keep)
            self.sh("pkill -f '[f]ake_report.py'; rm -f /etc/systemd/system/serverperimeter.service.d/traps-test.conf /tmp/fake_report.*; systemctl daemon-reload; systemctl restart serverperimeter")
            self.wait_panel()
        return "; ".join(done) + "; restart and licence"

    def threat(self):
        """The threat analyses: every one answered, a scanner and an injection seen in the score and in the attack kinds,
        the signatures back after a restart without new requests, and the licence."""
        lic = licence("--days", "2")
        me = base.CLIENT
        names = "scores scanners bruteforce scraping heavy fpclusters asnrisk geoanomaly rhythm sessions referers attacktypes errcorr patternheat fpasn sankey forecast".split()

        def ask(path, want=200):
            return self.ask("GET", path, want=want)

        until = self.until

        def mine():
            return next((r for r in ask("/api/threat/scores?m=5&limit=3000")["ips"] if r["ip"] == me), None)

        def kinds(m=5):
            return {t["type"]: t["n"] for t in ask("/api/threat/attacktypes?m=%d" % m)["types"]}
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        tool_ua = {"User-Agent": "python-requests/2.31"}
        for i in range(6):
            base.request("a.test", "/.git/config?n=%d" % i, headers=tool_ua)
        base.request("a.test", "/?id=1%27%20union%20select%201,2--", headers=tool_ua)
        base.request("b.test", "/?f=..%2F..%2Fetc%2Fpasswd", headers=tool_ua)
        until("the requests did not reach the score", lambda: (mine() or {}).get("score", 0) >= 50 and kinds().get("sqli") and kinds().get("lfi"), 40)
        row = mine()
        got = {r["k"]: r["w"] for r in row["reasons"]}
        if got.get("inj") != 25 or got.get("scan") != 20 or got.get("tool") != 15 or row["n"] < 8 or row["bot"] != {"claimed": None, "verified": None} or row["protected"]:
            raise Failed("my score: %s" % row)
        k = kinds()
        if k["scan"] < 6 or k["sqli"] < 1 or k["lfi"] < 1:
            raise Failed("attack kinds: %s" % k)
        for name in names:
            j = ask("/api/threat/%s?m=5" % name)
            if not isinstance(j, dict) or j.get("ok") is False:
                raise Failed("%s: %s" % (name, str(j)[:200]))
        sc = next((r for r in ask("/api/threat/scanners?m=5")["ips"] if r["ip"] == me), None)
        if not sc or sc["scan"] < 6 or "a.test/.git/config" not in sc["paths"] or sc["sus"] != ["araç", "enjeksiyon", "tarama"]:
            raise Failed("scanners: %s" % sc)
        if len(ask("/api/threat/forecast")["hours"]) != 168 or len(ask("/api/threat/patternheat?m=15")["minutes"]) != 15:
            raise Failed("forecast or pattern heat")
        e = ask("/api/threat/enrich/" + me)
        if e["ip"] != me or e["source"] != "feeds" or "asn" not in e or self.call("GET", "/api/threat/enrich/nonsense")[0] != 400:
            raise Failed("enrich: %s" % e)
        if len(ask("/api/threat/scores?m=5&limit=1")["ips"]) != 1:
            raise Failed("limit is not kept")
        # campaigns and escapees are answered here too (one client makes no campaign: the shape is looked at)
        camps, esc = ask("/api/threat/campaigns?m=15"), ask("/api/threat/escapees?m=15")
        if camps["m"] != 15 or not isinstance(camps["campaigns"], list) or esc["m"] != 15 or esc["scorer"] != "basit" or not isinstance(esc["ips"], list) or not isinstance(esc["patterns"], list):
            raise Failed("campaigns or escapees: %s %s" % (str(camps)[:150], str(esc)[:150]))

        def simulate(body, want=200):
            st, j = self.call("POST", "/api/threat/simulate", body)
            if st != want or j.get("ok") != (want == 200):
                raise Failed("simulate %s: %d %s" % (body, st, str(j)[:200]))
            return j
        rules = self.api("GET", "/api/bans")
        time.sleep(20)                                    # the hour looked at is kept for some seconds
        hour, day = simulate({"kind": "ip", "value": me, "action": "deny"}), simulate({"kind": "ip", "value": me, "action": "deny", "window": "24h"})
        if not hour["requests"] or day["requests"] < hour["requests"] or day["truncated"] or hour["top_ips"][0]["ip"] != me or len(hour["sample"]) != min(50, hour["requests"]):
            raise Failed("simulated deny of %s: %s / %s" % (me, str(hour)[:300], str(day)[:200]))
        url = simulate({"kind": "url", "value": r"/\.git/", "host": "a.test", "action": "challenge"})
        if not url["requests"] or [h["host"] for h in url["by_host"]] != ["a.test"]:
            raise Failed("simulated URL rule: %s" % str(url)[:300])
        simulate({"kind": "ip", "value": "104.16.0.1", "action": "deny"}, 400)       # Cloudflare's
        simulate({"kind": "url", "value": "(?P<a", "action": "deny"}, 400)
        simulate({"kind": "ip", "value": me, "window": "7d"}, 400)
        if self.api("GET", "/api/bans") != rules and {r["id"] for r in self.api("GET", "/api/bans")} != {r["id"] for r in rules}:
            raise Failed("a simulation changed the rules")
        prof = ask("/api/threat/profile?kind=ip&value=%s&m=60" % me)
        if not prof["found"] or not prof["blocked"] + prof["ok_n"] or "tarama" not in prof["sus"] or prof["top_ips"][0]["ip"] != me:
            raise Failed("profile: %s" % str(prof)[:400])
        typed = ask("/api/threat/profile?kind=pattern&value=a.test%7C/.git/config%7Cn%3D1&m=60")       # as the screen sends a typed address
        if typed["n"] < 6 or typed["value"] != "a.test|/.git/config|n=*":
            raise Failed("profile of a typed address: %s" % str(typed)[:300])
        if self.call("GET", "/api/threat/profile?kind=ip&value=nonsense")[0] != 400 or self.call("GET", "/api/threat/profile?kind=ip")[0] != 400:
            raise Failed("a profile of nothing is answered")
        comp = ask("/api/threat/compare")
        if not {"today", "yesterday", "lastweek"} <= set(comp) or not isinstance(comp["today"]["total"], int):
            raise Failed("compare: %s" % str(comp)[:300])
        if not isinstance(ask("/api/threat/suggestions?m=60")["items"], list) or not isinstance(ask("/api/anomalies"), list):
            raise Failed("suggestions or anomalies")
        if ask("/api/threat/incidents?days=1")["days"] != 1 or self.call("GET", "/api/threat/incident/999999999")[0] != 404:
            raise Failed("the list of incidents")
        # a restart: the signatures of the last hour are read back from the log, without a new request
        time.sleep(11)                                       # past the ten seconds an answer is kept
        before = kinds(60)
        self.must("systemctl restart serverperimeter", "restart")
        self.wait_panel()
        until("the signatures are not back after a restart", lambda: ask("/api/threat/attacktypes?m=60")["ready"] and kinds(60) == before, 40)
        if (mine() or {}).get("score", 0) < 50:
            raise Failed("my score after a restart: %s" % mine())
        self.call("POST", "/api/licence", {"remove": True})
        st, j = self.call("GET", "/api/threat/scores")
        self.call("POST", "/api/licence", {"text": lic})
        if st != 402:
            raise Failed("without a licence: %d" % st)
        return "17 analyses answered; my 8 requests scored %d (%s); kinds %s; back after a restart; 402 without a licence" % (row["score"], ", ".join(sorted(got)), {a: b for a, b in k.items() if b})

    def defence(self):
        """Incidents, the automatic defence and the weekly report: a rehearsal that changes nothing,
        the allow list respected, a rule made once and told over Telegram, its incident, a surge, a restart that loses
        and doubles nothing, the report, and the licence."""
        lic = licence("--days", "2")
        me = base.CLIENT

        ask, until = self.ask, self.until

        def told():
            return [x["body"]["text"] for x in self.sink() if x["kind"] == "telegram"]

        def made():
            return [r for r in self.api("GET", "/api/bans") if r["created_by"] == "otosavunma"]

        def knock(host, n):
            for i in range(n):
                base.request(host, "/yok-%d" % (i % 3))
        AD = "/api/threat/autodefense"
        rule = {"id": "hiz", "name": "Hız denemesi", "cond": {"kind": "ip_rate", "threshold": 20, "window_s": 60}, "action": "deny", "duration": "1h"}
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        self.start_sink()
        self.py("db.set_setting('telegram_token', '123:TESTTOKEN'); db.set_setting('alerts', dict(db.get_setting('alerts') or {}, chat_id='-100200')); "
                "c = db.conn(); c.execute(\"DELETE FROM settings WHERE key = 'autodefense'\"); c.commit()")
        try:
            st = ask("GET", AD)
            if st["enabled"] or len(st["rules"]) != 4 or not st["telegram"]:
                raise Failed("at first: %s" % str(st)[:300])
            for bad in ({"rules": "x"}, {"rules": [dict(rule, action="allow")]}, {"rules": [dict(rule, duration="2h")]}, {"rules": [dict(rule, cond={"kind": "ip_rate", "threshold": 0})]}):
                ask("POST", AD, bad, want=400)
            knock("a.test", 30)
            would = until("the rehearsal does not see me", lambda: [w for w in ask("POST", AD, {"test": True, "rules": [rule]})["would"] if w["value"] == me], 20)
            if would[0]["est"]["requests"] < 30 or would[0]["kind"] != "ip" or made() or ask("GET", AD)["rules"] == [rule]:
                raise Failed("rehearsal: %s; rules %s" % (would, made()))
            allow = self.add(kind="ip", value=me, action="allow", duration="1h", note="gwt allow")
            time.sleep(1)
            until("the allow list is not respected", lambda: not [w for w in ask("POST", AD, {"test": True, "rules": [rule]})["would"] if w["value"] == me], 70)
            self.clean()
            time.sleep(62)                                   # the allow list is read once a minute
            knock("a.test", 30)
            st = ask("POST", AD, {"enabled": True, "rules": [rule]})
            i, actor, payload, undo = self.last_audit("autodefense")
            if not st["enabled"] or actor != "admin" or payload != {"enabled": True, "rules": 1}:
                raise Failed("switched on: %s, audit %s %s" % (st["enabled"], actor, payload))
            r = until("no rule was made", made, 50)
            if len(r) != 1 or r[0]["value"] != me or r[0]["action"] != "deny" or r[0]["duration"] != "1h" or "Hız denemesi" not in r[0]["note"]:
                raise Failed("the rule: %s" % r)
            self.expect(403, "taken by the automatic defence")
            msg = until("nothing was told", told, 15)
            if len(msg) != 1 or me not in msg[0] or "#%d" % r[0]["id"] not in msg[0]:
                raise Failed("told: %s" % msg)
            time.sleep(2)
            log = ask("GET", AD)["log"][0]
            if (log["ok"], log["already"], log["notified"], log["enf_id"], log["value"]) != (1, 0, 1, r[0]["id"], me) or not log["incident_id"]:
                raise Failed("the log: %s" % log)
            inc = ask("GET", "/api/threat/incident/%d" % log["incident_id"])
            if not inc["auto"] or inc["rules"][:1] != [r[0]["id"]] or inc["n"] < 20 or inc["top_ips"][0]["ip"] != me or inc["rule_details"][0]["value"] != me:
                raise Failed("its incident: %s" % str(inc)[:400])
            self.api("POST", "/api/unban", {"id": r[0]["id"]})
            self.expect(200, "after removal")
            knock("a.test", 30)
            time.sleep(70)                                   # two rounds: the same target is left alone for an hour
            if made() or len(told()) != 1:
                raise Failed("taken again within the hour: %s" % made())
            ask("POST", AD, {"enabled": False})
            # a surge
            self.py("db.set_setting('incidents', {'wave_min_rpm': 60})")
            time.sleep(61 - time.time() % 60)
            knock("b.test", 120)
            wave = until("no surge", lambda: [x for x in ask("GET", "/api/threat/incidents?days=1")["incidents"] if x["kind"] == "wave" and x["host"] == "b.test"], 200)[0]
            if not wave["open"] or wave["n"] < 120 or wave["key"] != {"kind": "host", "value": "b.test", "label": "b.test"}:
                raise Failed("the surge: %s" % wave)
            # a restart: the same incident, nothing counted twice or left out
            total = "SELECT COALESCE(SUM(n), 0) FROM inc_hourly WHERE dim = 'act'"
            time.sleep(62)
            knock("b.test", 40)
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(75)
            again = [x for x in ask("GET", "/api/threat/incidents?days=1")["incidents"] if x["kind"] == "wave" and x["host"] == "b.test"]
            counted, logged = self.sql(total)[0][0], int(self.must("grep -hc ' HTTP\\|\"GET \\|\"POST \\|\"HEAD ' /var/log/haproxy.log", "log").split()[0])
            if [x["id"] for x in again] != [wave["id"]] or not again[0]["open"]:
                raise Failed("the surge after a restart: %s" % again)
            if again[0]["n"] < wave["n"] + 40 or again[0]["n"] > wave["n"] + 45:
                raise Failed("requests just before a restart: %d, then 40 more, %d after it" % (wave["n"], again[0]["n"]))
            if abs(counted - logged) > max(20, 0.05 * logged):
                raise Failed("counted by the hour: %d, in the log: %d" % (counted, logged))
            # the report
            rep = ask("POST", "/api/threat/report/weekly", {})
            if len(rep["text"].splitlines()) < 4 or "b.test" not in rep["text"]:
                raise Failed("the report: %r" % rep["text"])
            if rep["sent"] or len(told()) != 1:
                raise Failed("a preview was sent")
            rep = ask("POST", "/api/threat/report/weekly", {"send": True})
            if not rep["sent"] or told()[-1] != rep["text"]:
                raise Failed("sent: %s" % str(rep)[:200])
            self.call("POST", "/api/licence", {"remove": True})
            closed = [self.call("GET", p)[0] for p in (AD, "/api/threat/incidents")]
            self.call("POST", "/api/licence", {"text": lic})
            if closed != [402, 402]:
                raise Failed("without a licence: %s" % closed)
            return "rehearsed, allow list respected; one rule, one message, its incident, no second within the hour; a surge kept over a restart; %d requests by the hour (%d in the log); weekly report shown and sent" % (counted, logged)
        finally:
            self.call("POST", AD, {"enabled": False})
            for r in made():
                self.api("POST", "/api/unban", {"id": r["id"]})
            self.clean()
            self.py("c = db.conn(); c.execute(\"DELETE FROM settings WHERE key IN ('autodefense', 'incidents', 'telegram_token')\"); c.commit()")
            self.sh("pkill -f '[g]w-sink.py'")

    def crawl(self):
        """The record of search engine crawlers: every request once, also those made while the panel was down; what the
        reports say of them; settings, deleting with an archive, compacting, the time before the record from a rotated
        log, and the licence."""
        lic = licence("--days", "2")
        ua = {"User-Agent": "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}

        ask = self.ask
        until = self.until

        def visit(tag, n):
            for i in range(n):
                base.request("a.test", "/kayit-%s/kirmizi-kazak-%d?sort=a&renk=%d" % (tag, i, i), headers=ua)

        def kept(tag):
            return self.sql("SELECT COUNT(*) FROM gb_req WHERE host = 'a.test' AND path LIKE '/kayit-%s/%%' AND bot = 'Googlebot' AND fam = 'Googlebot Mobil'" % tag)[0][0]
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        run = "%d" % time.time()
        old = "/var/log/haproxy.log-%s.gz" % run                # a name not read before
        try:
            visit("a" + run, 7)
            until("not recorded", lambda: kept("a" + run) == 7)
            time.sleep(4)
            if kept("a" + run) != 7:
                raise Failed("recorded twice: %d of 7" % kept("a" + run))
            if len([x for x in ask("GET", "/api/gb/live?ver=all&host=a.test") if "a" + run in x["path"]]) != 7:
                raise Failed("the live view")
            # requests while the panel is down
            self.must("systemctl stop serverperimeter", "stop")
            visit("b" + run, 5)
            self.must("systemctl start serverperimeter", "start")
            self.wait_panel()
            until("what came while it was down is missing: %d of 5" % kept("b" + run), lambda: kept("b" + run) == 5, 30)
            visit("c" + run, 3)
            until("not recorded after a restart", lambda: kept("c" + run) == 3)
            time.sleep(4)
            if (kept("a" + run), kept("b" + run), kept("c" + run)) != (7, 5, 3):
                raise Failed("after a restart: %s" % [kept(x + run) for x in "abc"])
            # the reports
            names = "templates params kinds errors urls dupes daily hosts families compare sessions n304 waste robots pagination size slow".split()
            got = {n: ask("GET", "/api/gb/%s?days=3&ver=all&bot=all&host=a.test" % n) for n in names}
            for n in ("urls", "templates", "daily", "families"):
                if not got[n]:
                    raise Failed("%s is empty" % n)
            if "/kayit-a%s/" % run not in json.dumps(got["urls"]) or "Googlebot Mobil" not in json.dumps(got["families"], ensure_ascii=False):
                raise Failed("urls: %s, families: %s" % (str(got["urls"])[:300], str(got["families"])[:300]))
            o = ask("GET", "/api/gb/overview?days=3&ver=all&bot=all&host=a.test")
            n = self.sql("SELECT COUNT(*) FROM gb_req WHERE host = 'a.test' AND ts > %d" % (time.time() - 3 * 86400))[0][0]
            if o["n"] != n or n < 15:
                raise Failed("overview: %s requests, %d in the table" % (o["n"], n))
            for n in "overview tree rate ips blocked bots load rlsim guard heat".split():
                ask("GET", "/api/gb/%s?ver=all" % n)
            # settings
            st = ask("POST", "/api/gb/settings", {"keep_days": 4000, "archive": True, "err5_pct": 7, "indexnow": {"x": "y"}, "nonsense": 1})
            i, actor, payload, undo = self.last_audit("setting")
            seen = ask("GET", "/api/gb/settings")
            if (st["keep_days"], st["err5_pct"], st["indexnow"]) != (365, 7, {}) or seen["keep_days"] != 365 or actor != "admin" or payload["new"] != {"keep_days": 365, "err5_pct": 7}:
                raise Failed("settings: %s, audit %s %s" % (st, actor, payload))
            ask("POST", "/api/gb/settings", {"keep_days": 90, "err5_pct": 5})
            # the time before: a rotated log
            self.py("import gzip, time; t = time.strftime('%%d/%%b/%%Y:', time.gmtime()); y = time.strftime('%%d/%%b/%%Y:', time.gmtime(time.time() - 100 * 86400)); "
                    "l = [x for x in open('/var/log/haproxy.log', errors='replace') if 'kayit-a%s/' in x][:7]; gzip.open('%s', 'wt').writelines(x.replace('[' + t, '[' + y).replace('kayit-a', 'kayit-z') for x in l)" % (run, old))
            ask("POST", "/api/gb/backfill", {})
            bf = until("the rotated log was not read", lambda: (lambda b: b if b["state"] != "running" else None)(ask("GET", "/api/gb/backfill")), 60)
            if bf["state"] != "done" or bf["rows"] < 7 or kept("z" + run) != 7:
                raise Failed("from the rotated log: %s, %d rows" % (bf, kept("z" + run)))
            ask("POST", "/api/gb/backfill", {})
            until("read again", lambda: ask("GET", "/api/gb/backfill")["state"] == "done", 60)
            if kept("z" + run) != 7:
                raise Failed("a rotated log read twice: %d" % kept("z" + run))
            # deleting what is past its time, with an archive; the hours stay (summed up again from the start for the test)
            self.py("c = db.conn(); c.execute(\"DELETE FROM settings WHERE key = 'gb_roll_hw'\"); c.commit()")
            rec = ask("POST", "/api/gb/maint", {"op": "cleanup"})
            if rec["req_deleted"] < 7 or rec["arch_rows"] != rec["req_deleted"] or rec.get("err") or kept("z" + run) or kept("a" + run) != 7:
                raise Failed("deleting: %s, left %d and %d" % (rec, kept("z" + run), kept("a" + run)))
            rows = int(self.must("zcat '%s'/gb_req-*.csv.gz | grep -c kayit-z%s" % (ask("GET", "/api/gb/storage")["archive"]["dir"], run), "archive").split()[0])
            hours = self.sql("SELECT COALESCE(SUM(n), 0) FROM gb_hour WHERE hour < %d" % ((time.time() - 90 * 86400) // 3600))[0][0]
            if rows != 7 or hours < 7:
                raise Failed("archived %d, in the hours %d" % (rows, hours))
            ask("POST", "/api/gb/maint", {"op": "vacuum"})
            m = until("compacting does not end", lambda: (lambda m: m if m["state"] == "idle" else None)(ask("GET", "/api/gb/storage")["maint"]), 60)
            if m["last"].get("err") or not m["last"]["after"]:
                raise Failed("compacting: %s" % m)
            s = ask("GET", "/api/gb/storage")
            if not s["has_dbstat"] or s["coverage"]["raw_rows"] < 15 or not s["archive"]["n"] or [x["kind"] for x in s["log"][:2]] != ["VACUUM", "silme"]:
                raise Failed("storage: %s" % str({k: s[k] for k in ("has_dbstat", "coverage", "archive", "log")})[:400])
            ask("POST", "/api/gb/maint", {"op": "x"}, want=400)
            ask("GET", "/api/gb/outages")
            # without a licence
            self.call("POST", "/api/licence", {"remove": True})
            time.sleep(2)
            visit("d" + run, 3)
            time.sleep(5)
            closed, n = self.call("GET", "/api/gb/overview")[0], kept("d" + run)
            self.call("POST", "/api/licence", {"text": lic})
            if closed != 402 or n:
                raise Failed("without a licence: %d, %d recorded" % (closed, n))
            return "each request once, also 5 made while the panel was down; %d reports; a rotated log read once; %d rows archived and deleted; compacted; off without a licence" % (len(names), rec["req_deleted"])
        finally:
            self.sh("rm -f %s" % old)
            self.call("POST", "/api/gb/settings", {"keep_days": 90, "err5_pct": 5})

    FAKE_GOOGLE = """
import base64, http.server, json, subprocess, urllib.parse
def log(**k): open("/tmp/fake_google.log", "a").write(json.dumps(k) + "\\n")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, v, code=200):
        b = json.dumps(v).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def allowed(self):
        if self.headers.get("Authorization") == "Bearer tok-1": return True
        self.out({"error": "no"}, 401)
    def do_GET(self):
        log(get=self.path)
        if not self.allowed(): return
        if self.path == "/webmasters/v3/sites":
            return self.out({"siteEntry": [{"siteUrl": "sc-domain:b.test", "permissionLevel": "siteOwner"}, {"siteUrl": "sc-domain:x.test", "permissionLevel": "siteUnverifiedUser"}]})
        self.out({"sitemap": [{"path": "https://b.test/sitemap.xml"}]})
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path == "/token":
            f = urllib.parse.parse_qs(b); t, _, g = f["assertion"][0].rpartition(".")
            d = lambda x: base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            open("/tmp/gw-sig", "wb").write(d(g)); open("/tmp/gw-text", "w").write(t)
            ok = subprocess.call(["openssl", "dgst", "-sha256", "-verify", "/tmp/gw-gsc.pub", "-signature", "/tmp/gw-sig", "/tmp/gw-text"], stdout=subprocess.DEVNULL) == 0
            log(token=json.loads(d(t.split(".")[1])), ok=ok, grant=f["grant_type"][0])
            return self.out({"access_token": "tok-1", "expires_in": 3600} if ok else {"error": "invalid_grant"}, 200 if ok else 400)
        log(post=self.path, body=json.loads(b))
        if self.path.startswith("/bot"): return self.out({"ok": True})
        if self.path == "/indexnow": return self.out({}, 202)
        if not self.allowed(): return
        if "urlInspection" in self.path:
            return self.out({"inspectionResult": {"indexStatusResult": {"verdict": "PASS", "coverageState": "Dizinde"}}})
        k = "2026-12-01" if json.loads(b)["dimensions"] == ["date"] else "https://b.test/gbq/page.html"
        self.out({"rows": [{"keys": [k], "clicks": 3, "impressions": 40, "position": 4.26}]})
Server(("127.0.0.1", 8096), H).serve_forever()
"""

    def questions(self):
        """The half of the crawl report that asks others: a page as Googlebot gets it, a site's pages one by one,
        sitemaps, Search Console with a signed key, IndexNow, the message at its hour - against a stand-in for Google,
        IndexNow and Telegram on the server."""
        lic = licence("--days", "2")
        conf = "/etc/systemd/system/serverperimeter.service.d/zz-questions-test.conf"

        ask = self.ask

        def seen():
            return [json.loads(x) for x in self.sh("cat /tmp/fake_google.log 2>/dev/null")[1].splitlines() if x.startswith("{")]

        def sent():
            return [x["body"]["text"] for x in seen() if x.get("post", "").startswith("/bot") and "Olay #" not in x["body"]["text"]]     # without alarms about the server
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        root = self.docroot("b.test")
        had = json.loads(self.py("import json; print(json.dumps([db.get_setting(k) for k in ('telegram_token', 'alerts', 'gbot')]))").splitlines()[-1])
        try:
            self.must("rm -f /tmp/fake_google.log /tmp/gw-gsc*; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/gw-gsc.pem 2>/dev/null && openssl pkey -in /tmp/gw-gsc.pem -pubout -out /tmp/gw-gsc.pub", "key pair")
            self.py("import json; json.dump({'type': 'service_account', 'client_email': 'gw@test', 'private_key_id': 'k1', 'private_key': open('/tmp/gw-gsc.pem').read(), 'token_uri': 'http://127.0.0.1:8096/token'}, open('/tmp/gw-gsc.json', 'w'))")
            self.text("/tmp/fake_google.py", SERVER + self.FAKE_GOOGLE)
            self.text(conf, "[Service]\n" + "".join("Environment=%s=http://127.0.0.1:8096%s\n" % x for x in (("SP_GSC_API", ""), ("SP_GSC_INSPECT", ""), ("SP_INDEXNOW", "/indexnow"), ("SP_TELEGRAM_API", ""))))
            # a page with everything there is to find, a sitemap index and a packed sitemap
            self.must("mkdir -p '%s/gbq'; [ -e '%s/robots.txt' ] && cp -a '%s/robots.txt' /tmp/gw-robots; true" % (root, root, root), "folder")
            self.text(root + "/gbq/page.html", '<html><head><title>Kırmızı kazak</title><link rel="canonical" href="/gbq/other.html"><meta name="robots" content="noindex, follow"><link rel="stylesheet" href="/gbq/a.css"><script src="https://elsewhere.test/x.js"></script></head><body>' + "x" * 4000 + "</body></html>")
            self.text(root + "/gbq/a.css", "a{}")
            self.text(root + "/robots.txt", "User-agent: *\nSitemap: https://b.test/gbq/index.xml\n")
            self.text(root + "/gbq/index.xml", "<sitemapindex><sitemap><loc>https://b.test/gbq/s.xml.gz</loc></sitemap></sitemapindex>")
            self.py("import gzip; gzip.open('%s/gbq/s.xml.gz', 'wt').write('<urlset><url><loc>https://b.test/gbq/page.html</loc><lastmod>2099-01-01</lastmod></url><url><loc>https://b.test/gbq/never.html?a=1&amp;b=2</loc></url></urlset>')" % root)
            self.must("chown -R --reference='%s' '%s/gbq' '%s/robots.txt'; chmod 755 '%s/gbq'" % (root, root, root, root), "owner")
            self.must("setsid -f python3 /tmp/fake_google.py > /tmp/fake_google.err 2>&1; systemctl daemon-reload && systemctl restart serverperimeter", "restart")
            self.wait_panel()
            self.py("import time; c = db.conn(); t = time.time(); c.executemany('INSERT INTO gb_req VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', [(t - 60 - i, 'b.test', p, '', 'GET', 200, 20, 5000, 'Googlebot', 'Googlebot Mobil', '66.249.66.1', 'AS15169', 'US', 1, '', '/gbq/x', 'html') for i, p in enumerate(['/gbq/page.html'] * 3 + ['/gbq/orphan.html'])]); c.commit()")
            n0 = self.sql("SELECT COUNT(*) FROM gb_req WHERE host = 'b.test' AND path = '/gbq/page.html' AND ver = 1")[0][0]
            # one page
            r = ask("POST", "/api/gb/fetch", {"url": "https://b.test/gbq/page.html"})
            if (r["status"], r["title"], r["canonical"], r["noindex"], r["canonical_other"], r["crawl_n"]) != (200, "Kırmızı kazak", "https://b.test/gbq/other.html", True, True, n0) or r["diff"]:
                raise Failed("the page: %s" % {k: r.get(k) for k in ("status", "title", "canonical", "noindex", "canonical_other", "crawl_n", "diff", "user")})
            if [(x["url"], x["st"]) for x in r["resources"]] != [("https://b.test/gbq/a.css", 200)] or r["conditional"].get("status") not in (200, 304):
                raise Failed("resources or the conditional request: %s %s" % (r["resources"], r["conditional"]))
            if ask("POST", "/api/gb/fetch", {"url": "http://b.test/gbq/page.html"})["title"] != "Kırmızı kazak":
                raise Failed("the page over plain http")
            self.text(root + "/gbq/page.html", "<title>Yeni</title>")
            r = ask("POST", "/api/gb/fetch", {"url": "https://b.test/gbq/page.html"})
            if not r["changed_since_prev"] or r["title"] != "Yeni" or not r["prev"]:
                raise Failed("a changed page: %s" % str(r)[:400])
            for u in ("http://169.254.169.254/x", "file:///etc/passwd", "https://127.0.0.1/", ""):
                ask("POST", "/api/gb/fetch", {"url": u}, want=400)
            # the site's pages one by one
            ask("POST", "/api/gb/audit", {"host": "b.test"})
            for _ in range(40):
                a = ask("GET", "/api/gb/audit?host=b.test")
                if a["state"] == "done":
                    break
                time.sleep(1)
            by = {x["url"]: x.get("status") for x in a["rows"]}
            if a["state"] != "done" or by.get("https://b.test/gbq/page.html") != 200 or a["done"] != a["total"]:
                raise Failed("checking the site: %s" % str(a)[:400])
            # sitemaps
            m = ask("GET", "/api/gb/sitemap?host=b.test&refresh=1")
            if (m["n"], m["errors"], len(m["sitemaps"]), [x["path"] for x in m["stale"]], [x["path"] for x in m["not_crawled"]]) != (2, [], 2, ["/gbq/page.html"], ["/gbq/never.html?a=1&b=2"]) or "/gbq/orphan.html" not in [x["path"] for x in m["orphan"]]:
                raise Failed("sitemap: %s" % str(m)[:600])
            t = ask("GET", "/api/gb/tasks?host=b.test")["md"]
            if "b.test" not in t or "## Sitemap" not in t:
                raise Failed("tasks: %s" % t[:300])
            # Search Console
            ask("GET", "/api/gb/gsc/summary?host=b.test", want=404)
            for bad in ("/etc/passwd", "relative.json", "/none.json"):
                ask("POST", "/api/gb/gsc/keys", {"op": "add", "path": bad}, want=400)
            ask("POST", "/api/gb/gsc/keys", {"op": "add", "path": "/tmp/../tmp/gw-gsc.json"})
            i, actor, payload, undo = self.last_audit("setting")
            if actor != "admin" or "gw-gsc" in str(payload):
                raise Failed("audit of the key: %s %s" % (actor, payload))
            g = ask("GET", "/api/gb/gsc/sites?force=1")
            if g["sites"] != {"sc-domain:b.test": "gw@test"} or g["err"]:
                raise Failed("properties: %s" % g)
            k = ask("GET", "/api/gb/gsc/keys")["keys"][0]
            if not k["ok"] or k["sites"] != ["sc-domain:b.test"] or k["path"] != "/tmp/gw-gsc.json":
                raise Failed("key state: %s" % k)
            v = ask("GET", "/api/gb/gsc/summary?host=b.test")
            if v["dates"] != [{"d": "2026-12-01", "clicks": 3, "impr": 40}] or (v["pages"][0]["pos"], v["pages"][0]["crawl_n"]) != (4.3, n0) or v["sitemap_err"]:
                raise Failed("summary: %s" % v)
            if ask("POST", "/api/gb/gsc/inspect", {"url": "https://b.test/gbq/page.html"})["verdict"] != "PASS":
                raise Failed("inspection")
            ask("GET", "/api/gb/gsc/summary?host=b.test")
            tokens = [x for x in seen() if "token" in x]
            if len(tokens) != 1 or not tokens[0]["ok"] or tokens[0]["token"]["iss"] != "gw@test":
                raise Failed("tokens asked for: %s" % tokens)
            ask("POST", "/api/gb/gsc/keys", {"op": "remove", "path": "/tmp/gw-gsc.json"})
            # IndexNow
            ask("POST", "/api/gb/indexnow", {"host": "b.test", "urls": ["https://b.test/x"]}, want=400)
            n = ask("POST", "/api/gb/indexnow", {"action": "setup", "host": "b.test"})
            got = self.must("cat '%s'; stat -c ' %%U %%a' '%s'; stat -c '%%U' '%s'" % (n["file"], n["file"], root), "key file").split()
            if got != [n["key"], got[1], "644", got[1]]:
                raise Failed("key file: %s" % got)
            ask("POST", "/api/gb/indexnow", {"host": "b.test", "from": "stale"})
            x = [x for x in seen() if x.get("post") == "/indexnow"]
            if len(x) != 1 or x[0]["body"]["urlList"] != ["https://b.test/gbq/page.html", "https://b.test/gbq/never.html?a=1&b=2"] or x[0]["body"]["key"] != n["key"]:
                raise Failed("IndexNow got: %s" % x)
            if ask("GET", "/api/gb/settings")["indexnow"] != {"b.test": True}:
                raise Failed("the key is shown or lost")
            # the message, by hand and at its hour
            self.py("import time; db.set_setting('telegram_token', 'T'); a = db.get_setting('alerts') or {}; a['chat_id'] = '5'; db.set_setting('alerts', a); g = db.get_setting('gbot') or {}; g.update(report=False); db.set_setting('gbot', g)")
            r = ask("POST", "/api/gb/report", {"days": 1})
            if not r["ok"] or sent() != [r["text"]] or "b.test" not in r["text"]:
                raise Failed("report: %s | %s" % (r, sent()))
            self.py("import time; g = db.get_setting('gbot') or {}; g.update(report=True, report_hour=time.localtime().tm_hour, weekly_dow=(time.localtime().tm_wday + 1) % 7); db.set_setting('gbot', g); c = db.conn(); c.execute(\"DELETE FROM settings WHERE key = 'gbot_report_sent'\"); c.commit()")
            time.sleep(75)
            n = len(sent())
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(75)
            if (n, len(sent())) != (2, 2):
                raise Failed("sent at its hour: %d, after a restart %d" % (n - 1, len(sent()) - 1))
            self.call("POST", "/api/licence", {"remove": True})
            closed = self.call("POST", "/api/gb/fetch", {"url": "https://b.test/"})[0]
            self.call("POST", "/api/licence", {"text": lic})
            if closed != 402:
                raise Failed("without a licence: %d" % closed)
            return "page, site check, packed sitemap, signed Search Console key asked once, IndexNow, one message at its hour also over a restart"
        finally:
            self.py("import json; v = json.loads(%r); c = db.conn(); [db.set_setting(k, x) if x is not None else c.execute('DELETE FROM settings WHERE key = ?', (k,)) for k, x in zip(('telegram_token', 'alerts', 'gbot'), v)]; "
                    "c.execute(\"DELETE FROM settings WHERE key IN ('gsc_key_files', 'gbot_report_sent')\"); c.commit()" % json.dumps(had))
            self.sh("pkill -f '[f]ake_google.py'; rm -rf %s /tmp/fake_google.* /tmp/gw-gsc* /tmp/gw-sig /tmp/gw-text '%s/gbq'; if [ -e /tmp/gw-robots ]; then mv /tmp/gw-robots '%s/robots.txt'; else rm -f '%s/robots.txt'; fi; systemctl daemon-reload; systemctl restart serverperimeter" % (conf, root, root, root))
            self.wait_panel()

    FAKE_WORLD = """
import hashlib, hmac, http.server, json, urllib.parse
RDAP = {"handle": "NET-1", "name": "TEST", "country": "TR", "startAddress": "9.9.9.0", "endAddress": "9.9.9.255", "cidr0_cidrs": [{"v4prefix": "9.9.9.0", "length": 24}],
        "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Test Org"]]], "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@test"]]]}]}]}
CLOUDS = {"/clouds/0": {"prefixes": [{"ip_prefix": "9.0.0.0/8", "region": "x-1", "service": "EC2"}]}, "/clouds/1": {"prefixes": [{"ipv4Prefix": "9.9.0.0/16", "scope": "eu"}]}, "/clouds/2": {"regions": []}}
def log(**k): open("/tmp/fake_world.log", "a").write(json.dumps(k) + "\\n")
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, v, code=200):
        b = v if isinstance(v, bytes) else json.dumps(v).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        p = self.path.split("?")[0]; log(get=self.path)
        if p.startswith("/rdap/"): return self.out(RDAP)
        if p.startswith("/clouds/"): return self.out(CLOUDS.get(p, b"9.9.9.9/32,TR,TR-34,Istanbul\\n"))
        if p == "/api/v2/check": return self.out({"data": {"abuseConfidenceScore": 42, "totalReports": 2, "reports": [{"reportedAt": "x", "categories": [21, 22], "comment": "c"}, {"reportedAt": "y", "categories": [21]}]}})
        self.out({}, 404)
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/hook":
            return (log(hook=json.loads(b), signed=self.headers.get("X-SP-Signature") == hmac.new(b"gizli", b, hashlib.sha256).hexdigest()), self.out({}))
        if self.path == "/api/v2/report":
            return (log(report=dict(urllib.parse.parse_qsl(b.decode()))), self.out({"data": {"abuseConfidenceScore": 50}}))
        log(post=self.path, body=json.loads(b)); self.out({"ok": True})
Server(("127.0.0.1", 8095), H).serve_forever()
"""

    def address_extras(self):
        """Notes, the watch list, marks and case files of an address, each with its audit record and what can be taken
        back; the webhook with its signature and the audit rows it is fed; registry, clouds, names and AbuseIPDB
        against stand-ins; the watch message; the incidents an address was in."""
        lic = licence("--days", "2")
        conf = "/etc/systemd/system/serverperimeter.service.d/zz-world-test.conf"
        ip = "9.9.9.9"

        ask = self.ask

        def seen(kind):
            return [x for x in (json.loads(l) for l in self.sh("cat /tmp/fake_world.log 2>/dev/null")[1].splitlines() if l.startswith("{")) if kind in x]

        until = self.until

        def undo():
            i = self.sql("SELECT MAX(id) FROM enf_audit WHERE undo IS NOT NULL")[0][0]
            st, j = self.call("POST", "/api/audit/%d/undo" % i)
            if st != 200 or not j.get("ok"):
                raise Failed("undo: %d %s" % (st, j))
        if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
            raise Failed("licence not stored")
        keys = ("telegram_token", "alerts", "ip_webhook", "ip_webhook_last", "ip_webhook_audit_id", "ip_alert_rules", "ip_conv_paths", "ip_digest_on", "ip_digest_sent", "abuseipdb_key")
        had = json.loads(self.py("import json; print(json.dumps([db.get_setting(k) for k in %r]))" % (keys,)).splitlines()[-1])
        # what a run that broke off left behind
        self.py("c = db.conn(); [c.execute('DELETE FROM ' + t) for t in ('ip_note', 'ip_watch', 'ip_fp', 'ip_case', 'ip_case_ip', 'ip_case_ev')]; c.commit()")
        try:
            self.text("/tmp/fake_world.py", SERVER + self.FAKE_WORLD)
            self.text(conf, "[Service]\n" + "".join("Environment=%s=http://127.0.0.1:8095%s\n" % x for x in (("SP_RDAP", "/rdap/"), ("SP_CLOUDS", "/clouds"), ("SP_ABUSE_API", "/api/v2/"), ("SP_TELEGRAM_API", ""))))
            self.py("db.set_setting('telegram_token', 'T'); a = db.get_setting('alerts') or {}; a['chat_id'] = '5'; db.set_setting('alerts', a); db.set_setting('abuseipdb_key', 'a' * 80)")
            self.must("rm -f /tmp/fake_world.log /opt/serverperimeter/feedcache/cloud_*; setsid -f python3 /tmp/fake_world.py > /tmp/fake_world.err 2>&1; systemctl daemon-reload && systemctl restart serverperimeter", "restart")
            self.wait_panel()
            # the webhook
            ask("POST", "/api/ipauto/webhook", {"url": "ftp://x", "events": []}, want=400)
            w = ask("POST", "/api/ipauto/webhook", {"url": "http://127.0.0.1:8095/hook", "secret": "gizli", "events": ["note", "watch", "case", "rule", "setting", "x"]})
            if w["cfg"]["secret"] != "•••" or w["cfg"]["events"] != ["note", "watch", "case", "rule", "setting"]:
                raise Failed("webhook: %s" % w)
            _, actor, payload, _ = self.last_audit("setting")
            if actor != "admin" or "gizli" in str(payload) or "8095" in str(payload) or payload["state"] != "set":
                raise Failed("audit of the webhook: %s" % payload)
            if ask("POST", "/api/ipauto/webhook", {"test": True})["last"]["status"] != 200 or not seen("hook")[0]["signed"]:
                raise Failed("test of the webhook: %s" % seen("hook"))
            # notes
            ask("GET", "/api/ip/1.2.3/note", want=400)
            n = ask("POST", "/api/ip/%s/note" % ip, {"note": "ilk not", "tags": " a, b ,a,,c"})
            if n["tags"] != ["a", "b", "c"] or ask("GET", "/api/ip/%s/note" % ip)["note"] != "ilk not":
                raise Failed("note: %s" % n)
            _, actor, payload, un = self.last_audit("ip.note")
            if (actor, payload) != ("admin", {"ip": ip, "op": "add", "note": "ilk not", "tags": "a,b,c"}) or un["old"] is not None:
                raise Failed("audit of the note: %s %s %s" % (actor, payload, un))
            ask("POST", "/api/ip/%s/note" % ip, {"note": "ikinci", "tags": "a"})
            undo()
            if ask("GET", "/api/ip/%s/note" % ip)["note"] != "ilk not":
                raise Failed("the note was not taken back")
            until("no event for the note", lambda: [x for x in seen("hook") if x["hook"]["kind"] == "note" and x["hook"]["data"]["note"] == "ikinci"])
            ask("POST", "/api/ip/%s/note" % ip, {"note": "", "tags": ""})
            # marks
            m = ask("POST", "/api/ip/%s/fp" % ip, {"score": 55, "parts": ["login", "boş UA"], "why": "iş ortağı"})["mark"]
            l = ask("GET", "/api/ipfp")
            if m["parts"] != ["login", "empty_ua"] or l["n"] != 1 or {x["k"] for x in l["parts"]} != {"login", "empty_ua"}:
                raise Failed("mark: %s %s" % (m, l))
            if ask("POST", "/api/ip/%s/fp" % ip, {"delete": True})["mark"] is not None:
                raise Failed("mark not removed")
            # case files
            ask("POST", "/api/cases", {"title": " "}, want=400)
            c = ask("POST", "/api/cases", {"title": "Kazıma", "note": "n", "ip": ip})
            path = "/api/cases/%d" % c["id"]
            ask("POST", path, {"op": "add_ip", "ip": "8.8.4.4", "note": "x"})
            ask("POST", path, {"op": "evidence", "text": "ilk istek", "ip": ip})
            ask("POST", path, {"op": "remove_ip", "ip": ip})
            v = ask("POST", path, {"op": "update", "status": "kapalı"})
            if [x["ip"] for x in v["ips"]] != ["8.8.4.4"] or v["evidence"][0]["text"] != "ilk istek" or v["status"] != "kapalı" or ask("GET", "/api/cases?ip=8.8.4.4")["cases"][0]["n_ips"] != 1 or ask("GET", "/api/cases?ip=" + ip)["cases"]:
                raise Failed("case: %s" % v)
            if self.last_audit("case.close")[2] != {"id": c["id"], "title": "Kazıma", "fields": ["status"], "status": "kapalı"}:
                raise Failed("audit of the case: %s" % (self.last_audit("case.close")[2],))
            ask("POST", path, {"op": "x"}, want=400)
            ask("POST", path, {"op": "delete"})
            ask("GET", path, want=404)
            # rules and paths, taken back
            r = ask("GET", "/api/ipauto/rules")
            if len(r["rules"]) != 2 or not r["telegram"]:
                raise Failed("rules: %s" % r)
            ask("POST", "/api/ipauto/rules", {"rules": [{"id": "k", "min_score": 900, "action": "sil"}]})
            if ask("GET", "/api/ipauto/rules")["rules"] != [{"id": "k", "label": "k", "min_score": 100, "need_attack": False, "need_leak_ok": False, "action": "notify", "enabled": False}]:
                raise Failed("stored rules")
            undo()
            if ask("POST", "/api/ipauto/conv", {"paths": ["/al", "yok"]})["paths"] != ["/al"] or not isinstance(ask("GET", "/api/ipauto/alerts")["alerts"], list):
                raise Failed("paths")
            # what others know
            d = ask("GET", "/api/ip/%s/rdap" % ip)
            if (d["org"], d["abuse_email"], d["cidr"], d["range"]) != ("Test Org", "abuse@test", ["9.9.9.0/24"], "9.9.9.0 – 9.9.9.255"):
                raise Failed("registry: %s" % d)
            ask("GET", "/api/ip/10.0.0.1/rdap", want=400)
            ask("GET", "/api/ip/%s/cloud" % ip)
            d = until("the clouds are not loaded", lambda: (lambda d: d if not d["loading"] else None)(ask("GET", "/api/ip/%s/cloud" % ip)))
            if [x["cidr"] for x in d["matches"]] != ["9.9.9.9/32"] * 4 + ["9.9.0.0/16"] or not d["relay"] or d["errors"]:
                raise Failed("clouds: %s" % d)
            d = ask("GET", "/api/ip/8.8.8.8/rdns?bot=Googlebot")
            if d["ptr"] != "dns.google" or not d["fcrdns"] or d["bot_method"] != "both" or [x["ok"] for x in d["steps"]] != [True] * 3:
                raise Failed("names: %s" % d)
            d = ask("GET", "/api/ip/%s/abuse" % ip)
            if d["score"] != 42 or d["categories"][0] != {"id": 21, "name": "Web App Attack", "n": 2}:
                raise Failed("reports: %s" % d)
            ask("POST", "/api/ip/127.0.0.1/abuse-report", {"categories": [21]}, want=400)
            ask("POST", "/api/ip/%s/abuse-report" % ip, {"categories": [99]}, want=400)
            ask("POST", "/api/ip/%s/abuse-report" % ip, {"categories": ["21", 15], "comment": "test"})
            if [(x["report"]["ip"], x["report"]["categories"]) for x in seen("report")] != [(ip, "15,21")] or len(ask("GET", "/api/abuse/categories")) != 14:
                raise Failed("report: %s" % seen("report"))
            # the watch list: a message on the first request, none again
            ask("POST", "/api/ip/%s/watch" % base.CLIENT, {"rpm": 0}, want=400)
            ask("POST", "/api/ip/%s/watch" % base.CLIENT, {"rpm": "", "on_return": True, "note": "ben"})
            for _ in range(65):
                base.request("a.test", "/izle")
                time.sleep(1)
                if seen("post"):
                    break
            t = [x["body"]["text"] for x in seen("post")]
            t = [x for x in t if "Olay #" not in x and "Incident #" not in x]      # alarms about the server itself
            if len(t) != 1 or base.CLIENT not in t[0] or "ben" not in t[0]:
                raise Failed("watch message: %s" % t)
            row = ask("GET", "/api/ip/%s/watch" % base.CLIENT)["watch"]
            if not row["last_alert"] or not row["last_seen"]:
                raise Failed("watch row: %s" % row)
            d = ask("POST", "/api/ipauto/digest", {"on": True, "send": True})
            if not d["on"] or base.CLIENT not in d["preview"] or len(seen("post")) != 2:
                raise Failed("summary: %s" % d)
            # audit rows through the webhook: a rule and a setting, nothing of the notes and cases
            self.add(kind="ip", value="9.9.9.10", duration="1h", note="kanca")
            until("the rule did not go out", lambda: [x for x in seen("hook") if x["hook"]["kind"] == "rule" and "9.9.9.10" in str(x["hook"]["data"])], 80)
            h = [x["hook"] for x in seen("hook")]
            if not [x for x in h if x["kind"] == "setting" and x["data"]["payload"].get("key") == "ip_conv_paths"] or [x for x in h if "action" in x["data"] and x["data"]["action"].startswith(("ip.", "case."))] or not all(x["signed"] for x in seen("hook")):
                raise Failed("audit through the webhook: %s" % str(h)[-500:])
            # incidents
            self.py("import json, time; t = time.time(); c = db.conn(); c.execute('INSERT INTO inc_incidents(id, kind, label, t_start, t_end, t_seen, open, detail) VALUES (99001, ?, ?, ?, ?, ?, 0, ?)', ('rps', 'x', t - 60, t, t, json.dumps({'ip': {'9.9.9.9': 3}}))); c.commit()")
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            until("the address is not tied to its incident", lambda: self.sql("SELECT inc FROM inc_ip WHERE ip = '9.9.9.9'") == [[99001]], 60)
            if [x["id"] for x in ask("GET", "/api/ip/9.9.9.9/history")["incidents"]] != [99001]:
                raise Failed("the history of the address does not name the incident")
            self.call("POST", "/api/licence", {"remove": True})
            closed, free = self.call("GET", "/api/cases")[0], self.call("GET", "/api/ip/%s/note" % ip)[0]
            self.call("POST", "/api/licence", {"text": lic})
            if (closed, free) != (402, 200):
                raise Failed("without a licence: %d %d" % (closed, free))
            return "notes, marks, cases, rules taken back; signed webhook, audit rows without secrets; registry, clouds, names, reports; one watch message; incidents"
        finally:
            self.py("import json; v = json.loads(%r); c = db.conn(); [db.set_setting(k, x) if x is not None else c.execute('DELETE FROM settings WHERE key = ?', (k,)) for k, x in zip(%r, v)]; "
                    "[c.execute(q) for q in ('DELETE FROM ip_watch', 'DELETE FROM inc_ip WHERE inc = 99001', 'DELETE FROM inc_incidents WHERE id = 99001')]; c.commit()" % (json.dumps(had), keys))
            self.sh("pkill -f '[f]ake_world.py'; rm -f %s /tmp/fake_world.* /opt/serverperimeter/feedcache/cloud_*; systemctl daemon-reload; systemctl restart serverperimeter" % conf)
            self.wait_panel()
            self.clean()

    def graph(self):
        """The relation graph: made-up groups of addresses with a common tool and path, kept apart, a file Gephi can read,
        and a rule for a whole cluster that passes over who is to be left alone."""
        ask = self.ask
        def drop():
            for i, in self.sql("SELECT id FROM enf_rules WHERE active = 1 AND created_by = 'grafik'"):
                self.call("POST", "/api/unban", {"id": i})
        tool = {"User-Agent": "sqlmap/1.7"}
        bot = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
        try:
            # past requests of made-up addresses, two groups that share a tool and a path
            self.log([{"ip": ("45.155.206.%d" if i % 2 else "45.155.207.%d") % (i % 24 + 1), "host": "a.test", "uri": "/graf/a%d?x=1" % (i % 2), "st": 404 if i % 2 else 200,
                       "ua": "nikto" if i % 2 else "Mozilla/5.0 test", "fp": "abcd%04d" % (i % 2), "cc": ("NL", "ZZ")[i % 2], "asn": ("AS64501", "AS64500")[i % 2], "ago": 50 - i * 0.2} for i in range(240)])
            for i in range(4):
                base.request("a.test", "/graf/benim?n=%d" % i, headers=tool)
            time.sleep(3)
            a = ask("GET", "/api/graph2?m=5")
            ids = {n["id"]: n for n in a["nodes"]}
            me = "ip:" + base.CLIENT
            if me not in ids or not [l for l in a["links"] if l["source"] == me and l["type"] == "ua"] or not a["clusters"]:
                raise Failed("the graph: %s" % str(a["meta"]))
            made = [i for i in ids if i.startswith(("ip:45.155.206.", "ip:45.155.207."))]
            note = "%d nodes" % len(ids)
            c = {ids[i]["cluster"] for i in made if i.startswith("ip:45.155.206.")}
            # one group may fall into two clusters (addresses active in the same seconds are tied too), but the two never mix
            if len(made) != 24 or c & {ids[i]["cluster"] for i in made if i.startswith("ip:45.155.207.")}:
                raise Failed("made-up addresses: %d in clusters %s" % (len(made), c))
            if any(ids[i]["n"] != 10 for i in made):
                raise Failed("requests of the made-up addresses: %s" % {i: ids[i]["n"] for i in made})
            f = ask("GET", "/api/graph2/timeline?m=5")
            if not f["frames"] or me not in f["frames"][-1]["nodes"] + f["frames"][0]["nodes"] + sum((x["nodes"] for x in f["frames"]), []):
                raise Failed("minute by minute: %s" % str(f)[:300])
            x = base.request("panel", "/api/graph2/export?fmt=gexf&m=5", tls=True, port=6969, headers={"Cookie": self.cookie})
            import xml.etree.ElementTree as ET
            t = ET.fromstring(x.body if isinstance(x.body, (bytes, str)) else x.text)
            if len(list(t.iter("{http://www.gexf.net/1.2draft}node"))) < 5:
                raise Failed("the file has no nodes")
            ask("GET", "/api/graph2?q=st:9", want=400)
            ask("GET", "/api/graph2?collapse=x", want=400)
            ask("GET", "/api/graph2/export?fmt=pdf", want=400)
            # a rule for a cluster
            ask("POST", "/api/graph2/cluster-action", {"cluster_nodes": [me], "action": "allow"}, want=400)
            ask("POST", "/api/graph2/cluster-action", {"cluster_nodes": ["host:a.test"], "kind": "ip"}, want=400)
            j = ask("POST", "/api/graph2/cluster-action", {"cluster_nodes": [me, "ip:127.0.0.1", "asn:AS13335"], "kind": "ip", "action": "deny", "duration": "1h"})
            if (j["added"], j["skipped"]) != (1, 1):
                raise Failed("cluster rule: %s" % j)
            self.expect(403, "after a rule from the graph")
            drop()
            self.expect(200, "after removal")
            base.request("a.test", "/graf/bot", headers=bot)
            time.sleep(12)
            # a false Googlebot is not spared; the same address on the allow list is
            net = {"cluster_nodes": [], "kind": "net", "value": base.CLIENT + "/32", "action": "deny", "duration": "1h"}
            j = ask("POST", "/api/graph2/cluster-action", net)
            if j["added"] != 1:
                raise Failed("a false crawler: %s" % j)
            drop()
            self.add(kind="ip", value=base.CLIENT, action="allow", duration="1h", note="gwt allow")
            time.sleep(11)
            j = ask("POST", "/api/graph2/cluster-action", net)
            if j["added"] or "whitelist" not in j["results"][0]["reason"]:
                raise Failed("an address on the allow list: %s" % j)
            return note + "; two made-up groups kept apart; minute by minute; GEXF; a cluster rule bites and spares"
        finally:
            drop()
            self.clean()

    def long_list(self):
        """A deny list of 100,000: the panel opens without waiting for it, a list that shrank is not taken out one by
        one, a standstill does not empty it, and a panel that hangs is started again."""
        lic = licence("--days", "2")
        drop = "/etc/systemd/system/serverperimeter.service.d/hang-test.conf"

        def count():
            return int(self.py("print(haproxy('show map /etc/haproxy/hpm/abuse.map').count('0x'))"))

        def start(want):
            """Starts the stopped panel. -> seconds until it answers, until the running list is as long as wanted"""
            t = time.time()
            self.must("systemctl start serverperimeter", "start")
            self.must("for i in $(seq 1 300); do curl -sk -m 2 -o /dev/null https://127.0.0.1:6969/login && exit 0; sleep 0.1; done; exit 1", "the panel does not open")
            opened = time.time() - t
            while count() != want:
                if time.time() - t > 90:
                    raise Failed("%d in the running list, not %d" % (count(), want))
                time.sleep(1)
            return opened, time.time() - t
        fill = ("import time, ipaddress; c = db.conn(); t = time.time() - %d; "
                "c.executemany(\"INSERT OR REPLACE INTO abuse_ips(ip, score, cc, first_seen, last_seen, src) VALUES (?, 100, 'ZZ', ?, ?, 'list')\", "
                "[(str(ipaddress.ip_address(0x0b000000 + i)), t, t) for i in range(%d)]); c.commit()")
        try:
            if self.call("POST", "/api/licence", {"text": lic})[0] != 200:
                raise Failed("licence not stored")
            self.must("systemctl stop serverperimeter", "stop")
            self.py("c = db.conn(); c.execute('DELETE FROM abuse_ips'); c.execute('DELETE FROM abuse_checks'); c.commit()")
            self.py(fill % (0, 100000))
            full = start(100000)
            self.must("systemctl stop serverperimeter", "stop")
            self.py("c = db.conn(); c.execute('DELETE FROM abuse_ips WHERE rowid > 9000'); c.commit()")
            less = start(9000)
            if max(full[0], less[0]) > 15:
                raise Failed("the panel opened after %.1f and %.1f s" % (full[0], less[0]))
            # three days without a new list
            self.must("systemctl stop serverperimeter", "stop")
            self.py("import time; db.set_setting('abuseipdb_key', 'a' * 80); db.set_setting('abuse_last_ok', time.time() - 3 * 86400); c = db.conn(); c.execute('UPDATE abuse_ips SET last_seen = ?', (time.time() - 3 * 86400,)); c.commit()")
            start(9000)
            self.must("systemctl stop serverperimeter", "stop")
            self.py("db.set_setting('abuseipdb_key', '')")
            start(0)
            # a panel that hangs: here stopped from outside
            self.text(drop, "[Service]\nWatchdogSec=12\nTimeoutStopSec=5\n")
            self.must("systemctl daemon-reload && systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(20)
            pid = self.must("systemctl show -p MainPID --value serverperimeter", "pid").strip()
            if self.must("systemctl show -p NRestarts --value serverperimeter", "restarts").strip() != "0":
                raise Failed("a working panel was started again")
            t = time.time()
            self.must("kill -STOP %s" % pid, "hang")
            while self.must("systemctl show -p MainPID --value serverperimeter", "pid").strip() in (pid, "0"):
                if time.time() - t > 60:
                    raise Failed("a hanging panel is left hanging")
                time.sleep(1)
            self.wait_panel()
            back = time.time() - t
        finally:
            self.sh("rm -f %s; systemctl daemon-reload; systemctl restart serverperimeter" % drop)
            self.wait_panel()
            self.py("c = db.conn(); c.execute('DELETE FROM abuse_ips'); c.execute(\"DELETE FROM settings WHERE key IN ('abuseipdb_key', 'abuse_last_ok', 'abuse_gap', 'licence')\"); c.commit()")
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
        return "100,000: open after %.1f s, loaded after %.0f; 91,000 gone: open after %.1f, done after %.0f; a hanging panel back after %.0f s" % (full + less + (back,))

    def lock_order(self):
        """With a debug build: no two locks were taken in opposite orders in any of the checks before."""
        text = self.must("journalctl -u serverperimeter --no-pager -o cat | grep 'LOCK ORDER' | sort | uniq -c | head -20; true", "journal")
        if "LOCK ORDER" in text:
            raise Failed(text[:3000])
        return "nothing reported" + ("" if os.environ.get("SP_BINARY") else " (a release build does not look)")

    def after_reboot(self):
        self.add(kind="ip", value=base.CLIENT, duration="1h", note="gwt reboot")
        try:
            self.sh("systemctl reboot")
            time.sleep(15)
            self.wait_panel(360)
            rc, out = self.sh("systemctl is-active serverperimeter haproxy | tr '\\n' ' '")
            if out.split() != ["active"] * 2:
                raise Failed("units: %s" % out.strip())
            self.expect(403, "banned after the reboot")
            self.both("ban", base.CLIENT)
        finally:
            self.clean()
        self.expect(200, "after removal")
        return "both units active, the ban holds, removal works"

    def run(self):
        with open(os.path.join(HERE, "results", self.inst, "state.json")) as f:
            self.password = json.load(f)["password"]
        self.checks, self.notes = [], []
        if not self.check("the program in place", self.deploy):
            return self.finish()
        self.clean()
        for name, method in CHECKS:
            if not self.only or any(o in name for o in self.only):
                # a trap a check walked into on purpose denies this client: not a matter for the next one
                for r in self.api("GET", "/api/bans"):
                    if r["created_by"] == "honeypot" and r["value"] == base.CLIENT:
                        self.api("POST", "/api/unban", {"id": r["id"]})
                self.check(name, getattr(self, method))
        return self.finish()


# in this order; the last ones restart the server or look at what the others left
CHECKS = [("ban: 403, then 200 again", "ban"), ("challenge page and verification", "challenge"),
          ("every kind of rule reaches its map", "kinds"), ("what must be refused is refused", "refused"),
          ("URL rule of one site", "url_rule"), ("prolonging and taking back", "prolong_and_undo"),
          ("400 rules from a script", "many"), ("expiry", "expiry"), ("last hit keeps a rule", "last_hit"),
          ("panel down", "panel_down"), ("HAProxy reload, panel restart", "reload_and_restart"),
          ("mode switch", "mode"), ("haproxy.cfg through one writer", "config_file"), ("order of the layers", "layer_order"),
          ("rate limit", "rate_limit"), ("URL protection", "url_protection"), ("user agent rules", "agent_rules"),
          ("country rules", "country_rules"), ("bot policy and robots.txt", "bot_policy"),
          ("verification port", "verification"), ("web stack detection", "stack"), ("setup screen", "setup"),
          ("users, roles and second factor", "users"), ("API keys and commands", "api_keys"), ("MCP", "mcp"),
          ("backup and restore", "backup"), ("history and log search", "history"), ("telegram and alerts", "telegram"),
          ("licence", "licence"), ("daily digest", "digest"), ("data centre rules", "datacentre"),
          ("reverse names", "reverse_names"), ("abuse list", "abuse_list"), ("threat lists", "threat_lists"),
          ("google crawlers", "google_crawlers"), ("bot verification", "bot_verification"), ("traps and reports", "traps"),
          ("threat analyses", "threat"), ("incidents and defence", "defence"), ("crawler record", "crawl"),
          ("crawler questions", "questions"), ("address notes and look-ups", "address_extras"),
          ("relation graph", "graph"), ("memory page", "memory_page"), ("MySQL page", "mysql_page"),
          ("every GET address answers", "every_route"), ("long list and hang", "long_list"), ("reboot", "after_reboot"),
          ("sites through HAProxy", "sites"), ("order of the locks", "lock_order"),
          ("haproxy -c with the maps as written", "cfg")]


def main(args):
    if args == ["--list"]:
        print("\n".join(name for name, _ in CHECKS))
    elif args == ["--routes"]:
        print("\n".join(path for path, _ in routes.requests()))
    elif not args or args[0].startswith("-"):
        print(__doc__)
        return 0 if args in (["--help"], ["-h"]) else 2
    else:
        out = os.path.join(HERE, "results", args[0] + "-panel")
        os.makedirs(out, exist_ok=True)
        run = Panel(args[0], out)
        run.only = args[1:]                 # words: only the checks whose name has one of them
        return run.run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
