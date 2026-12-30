#!/usr/bin/env python3
"""Run the panel's HAProxy contract against real HAProxy binaries and print one result table.

    python3 tests/haproxy/run-compat.py                 # the installed HAProxy + every build under the build dir
    python3 tests/haproxy/run-compat.py 3.0.35
    python3 tests/haproxy/run-compat.py --maps /etc/haproxy/hpm    # compiles a server's own rules as well

The configuration is the one the program writes (make-config.py; needs the built program). What the panel itself does with
the maps is tested in rs/src/haproxy.rs and on real servers (tests/cloud/panel.py); here it is what HAProxy does.

Every instance is a separate process on 127.0.0.1 high ports with its own config, maps and stats socket under
/opt/gw-haproxy-test/run/<version>/. The live HAProxy, its socket and /etc/haproxy are never written.
Exit status is 0 only when no check failed.
"""
import argparse
import calendar
import glob
import http.server
import importlib.util
import json
import os
import re
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = "/opt/gw-haproxy-test"

os.makedirs(ROOT + "/run", exist_ok=True)
_spec = importlib.util.spec_from_file_location("make_config", os.path.join(HERE, "make-config.py"))
mk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mk)

UA = "Mozilla/5.0 (X11; Linux x86_64) compat-test"
P = mk.PORTS


# ---------------------------------------------------------------- what the program does, in short

# as in rs/src/collector.rs
LINE = re.compile(r"""haproxy\[\d+\]: (?P<pre>[^\[\]"]+) \[(?P<ts>\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d(?:\.\d+)?)\] """
                  r"""(?P<fe>\S+) (?P<st>-?\d+) (?P<bytes>-?\d+) (?P<ms>-?\d+) "(?P<req>.*?)" "(?P<ua>.*?)\""""
                  r"""(?: (?P<fp>\S+) (?P<act>\S+) "(?P<al>[^"]*)")?(?: (?P<ci>[0-9a-fA-F.:]+))?(?: (?P<ref>[^\s"]+))?\s*$""")


def parse_line(line):
    """One request of the log as the panel reads it, or None."""
    m = LINE.search(line)
    pre = m.group("pre").split() if m else []
    if len(pre) != 4:
        return None
    ip, cc, via, asn = pre
    method, _, rest = m.group("req").partition(" ")
    host, uri = "-", rest
    if not method.startswith("<"):
        full = re.match(r"(.*?)https?://[^/?]*(.*)$", rest)
        host, uri = full.groups() if full and "/" not in full.group(1) else re.match(r"([^/]*)(.*)$", rest).groups()
        if full and not uri.startswith("/"):
            uri = "/" + uri
    path, _, query = uri.partition("?")
    whole, _, part = m.group("ts").partition(".")
    return {"ts": calendar.timegm(time.strptime(whole, "%d/%b/%Y:%H:%M:%S")) + float("0." + (part or "0")), "ip": m.group("ci") if ip == "-" and m.group("ci") else ip,
            "cc": cc, "via": via, "asn": asn, "fe": m.group("fe"), "st": int(m.group("st")), "bytes": int(m.group("bytes")), "ms": int(m.group("ms")), "method": method,
            "host": host, "path": path, "query": query, "ua": m.group("ua"), "fp": m.group("fp") or "-", "act": m.group("act") or "-", "al": m.group("al") or "-", "ref": m.group("ref") or "-"}


def escape(arg):
    """One argument of a runtime command, as in rs/src/haproxy.rs."""
    return re.sub(r"[\\; \t<]", lambda m: "\\" + m.group(0), arg)


class Runtime:
    """The admin socket of the tested HAProxy."""

    def __init__(self, sock, maps):
        if not sock.startswith(ROOT):
            raise SystemExit("not a socket of this test: " + sock)
        self.sock, self.maps = sock, maps

    def command(self, cmd):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(self.sock)
            s.sendall(cmd.encode("utf-8") + b"\n")
            out = b""
            while True:
                part = s.recv(65536)
                if not part:
                    return out.decode("utf-8", "replace").strip()
                out += part

    def path(self, name):
        return "%s/%s.map" % (self.maps, name)

    def change(self, op, name, key, value=None):
        """add, set or del. -> what HAProxy says against it, "" if nothing"""
        return self.command(" ".join([op, "map", self.path(name), escape(key)] + ([value] if value else [])))

    def lookup(self, name, key):
        m = re.search(r'found=yes.*?value="([^"]*)"', self.command("get map %s %s" % (self.path(name), escape(key))))
        return m.group(1) if m else None

    def entries(self, name):
        """[(key, value)] as `show map` lists them."""
        lines = [ln.split(" ", 2) for ln in self.command("show map " + self.path(name)).splitlines() if ln.strip()]
        if any(not ln[0].startswith("0x") or len(ln) != 3 for ln in lines):
            raise ValueError("show map %s: %s" % (name, lines[:2]))
        return [(ln[1], ln[2]) for ln in lines]

    def pid(self):
        m = re.search(r"^Pid: *(\d+)", self.command("show info"), re.M)
        return m and m.group(1)


# ---------------------------------------------------------------- dummy servers and log sink

class Web(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen = {}

    def _go(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        m = re.search(r"[?&]t=([\w-]+)", self.path)
        if m:
            Web.seen[m.group(1)] = (self.path, {k.lower(): v for k, v in self.headers.items()})
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b"ok")

    do_GET = do_POST = do_HEAD = _go

    def log_message(self, *a):
        pass


class WebServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass                    # connections are cut whenever a tested HAProxy stops


def start_web(pem):
    for port, tls in ((P["web"], False), (P["webs"], True)):
        s = WebServer(("127.0.0.1", port), Web)
        if tls:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(pem)
            s.socket = c.wrap_socket(s.socket, server_side=True)
        threading.Thread(target=s.serve_forever, daemon=True).start()


class LogSink:
    """Local syslog receiver; keeps what rsyslog would write (message without the <PRI> prefix)."""

    def __init__(self):
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        self.s.bind(("127.0.0.1", P["log"]))
        self.lines = []
        self.cv = threading.Condition()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            ln = re.sub(r"^<\d+>", "", self.s.recv(65535).decode("utf-8", "replace")).rstrip("\n")
            if '"' in ln:                          # request lines; skips "Proxy fe_http started."
                with self.cv:
                    self.lines.append(ln)
                    self.cv.notify_all()

    def wait(self, pred, start=0, timeout=6.0):
        end = time.monotonic() + timeout
        with self.cv:
            while True:
                for ln in self.lines[start:]:
                    if pred(ln):
                        return ln
                left = end - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(left)


# ---------------------------------------------------------------- clients

def raw(data, src="127.0.0.1", port=None, tls=False, linger=0.0, timeout=6.0):
    """Send bytes, return everything received until the peer closes (or our timeout)."""
    s = socket.create_connection(("127.0.0.1", port or P["https" if tls else "http"]), timeout=timeout,
                                 source_address=(src, 0))
    try:
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname="compat.test")
        if data:
            s.sendall(data)
        if linger is None:
            return b""
        out = b""
        while True:
            try:
                b = s.recv(65536)
            except (socket.timeout, ConnectionError, ssl.SSLError):
                break
            if not b:
                break
            out += b
        return out
    finally:
        s.close()


def req(host, uri, ip=None, ua=UA, method="GET", hdrs=(), tls=False, ver="1.1"):
    """One HTTP/1 request; with `ip` it arrives as if proxied by Cloudflare for that visitor. → (status, body)"""
    h = [f"{method} {uri} HTTP/{ver}", f"Host: {host}", "Connection: close"]
    if ua is not None:
        h.append(f"User-Agent: {ua}")
    if ip:
        h.append(f"CF-Connecting-IP: {ip}")
    h += hdrs
    out = raw(("\r\n".join(h) + "\r\n\r\n").encode("utf-8"), src=mk.CF_SRC if ip else "127.0.0.1", tls=tls)
    m = re.match(rb"HTTP/1\.[01] (\d{3})", out)
    return (int(m.group(1)) if m else 0), out.partition(b"\r\n\r\n")[2]


def curl(url, *args):
    r = subprocess.run(["curl", "-sk", "-m", "6", "-o", "/dev/null", "-w", "%{http_code} %{http_version}", *args, url],
                       stdout=subprocess.PIPE, universal_newlines=True)
    return r.stdout


# ---------------------------------------------------------------- one version

class Run:
    def __init__(self, label, binary, sink, maps=None):
        self.label, self.bin, self.sink, self.real = label, binary, sink, maps
        self.res = []            # (group, check, "ok" | "FAIL" | "note", detail)
        self.rawout = {}         # literal runtime API answers, compared with the 1.8 baseline
        self.proc = None

    def add(self, group, name, ok, detail=""):
        self.res.append((group, name, ok if isinstance(ok, str) else ("ok" if ok else "FAIL"), str(detail)[:400]))

    # -------- process

    def config(self):
        self.c = mk.build(f"{ROOT}/run/{self.label}", self.bin, self.real)
        self.rt = Runtime(self.c["sock"], self.c["maps"])
        for name, file in (("runnable config", self.c["cfg"]), ("config as installed" + (", a server's own maps" if self.real else ""), self.c["check"])):
            rc, text = self.verdict(file)
            msgs = [re.sub(r"^\[(\w+)\]\s*\S*\s*(\(\d+\))? ?: ", r"\1: ", ln) for ln in text.splitlines() if ln.startswith(("[WARNING]", "[ALERT]"))]
            self.add("config", name, rc == 0, "; ".join(msgs))
        rc, text = self.verdict(self.c["check"], "-q")
        self.add("config", "haproxy -c -q (before every change)", rc == 0, text)

    def verdict(self, file, *more):
        r = subprocess.run([self.bin, "-c", *more, "-f", file], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
        return r.returncode, r.stdout

    def start(self):
        self.err = open(f"{ROOT}/run/{self.label}/stderr.txt", "w")
        self.proc = subprocess.Popen([self.bin, "-W", "-db", "-f", self.c["cfg"], "-p", self.c["cfg"] + ".pid"],
                                     stdout=self.err, stderr=self.err)
        for _ in range(100):
            if self.proc.poll() is not None:
                break
            try:
                if self.rt.pid():
                    self.add("config", "starts (master-worker)", True)
                    return True
            except OSError:
                pass
            time.sleep(0.1)
        with open(self.err.name) as f:
            self.add("config", "starts (master-worker)", False, f.read())
        return False

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if self.proc:
            self.err.close()

    # -------- requests and the log parser

    def event(self, tag):
        ln = self.sink.wait(lambda x: "t=" + tag in x)
        return ln, (parse_line(ln) if ln else None)

    def case(self, tag, host, path, st, act, ip=None, group="rule", want=None, **kw):
        """Sends one tagged request; status, `act` and any `want` fields must come out of the real parser."""
        sep = "&" if "?" in path else "?"
        got, body = req(host, f"{path}{sep}t={tag}", ip, **kw)
        ln, e = self.event(tag)
        if e is None:
            self.add(group, tag, False, f"HTTP {got}; " + ("line not parsed: " + ln if ln else "no log line"))
            return None
        exp = {"st": st, "act": act, "host": host, "path": path.partition("?")[0], "ip": ip or "127.0.0.1",
               "via": "cf" if ip else "direct", "fe": "fe_https~" if kw.get("tls") else "fe_http",
               "ua": kw.get("ua", UA) or "-", "method": kw.get("method", "GET")}
        exp.update(want or {})
        bad = {k: (e[k], v) for k, v in exp.items() if e[k] != v}
        if got != st:
            bad["http"] = (got, st)
        if abs(e["ts"] - time.time()) > 30 or not re.fullmatch(r"[0-9a-f]{8}", e["fp"]) or e["ms"] < 0 or e["bytes"] <= 0:
            bad["ts/fp/ms/bytes"] = (e["ts"], e["fp"], e["ms"], e["bytes"])
        self.add(group, tag, not bad, f"got, expected: {bad}\n{ln}" if bad else "")
        e["_body"] = body
        return e

    def fresh(self):
        """A visitor address that no map mentions; rotated so that the per-IP rate limit stays out of the way."""
        self.n = getattr(self, "n", 0) + 1
        return f"198.51.100.{21 + self.n % 19}"

    def traffic(self):
        c, A, new = self.case, "198.51.100.%d", self.fresh
        c("normal-direct", "a.test", "/x/y?q=1", 200, "-", group="log", want={"cc": "--", "asn": "-", "al": "-", "ref": "-"})
        e = c("normal-cf", "a.test", "/", 200, "-", new(), group="log",
          want={"cc": "TR", "asn": "AS64496", "al": "tr-TR,tr;q=0.9", "ref": "www.google.com", "query": "t=normal-cf"},
          hdrs=["Accept-Language: tr-TR,tr;q=0.9", "Referer: https://www.Google.com/search?q=x"])
        fp = self.rawout["fingerprint of one fixed request"] = e["fp"] if e else None
        c("tls", "a.test", "/s", 200, "-", new(), group="log", tls=True)
        c("ipv6", "a.test", "/", 200, "-", "2001:db8::5", group="log", want={"cc": "NL", "asn": "AS64499"})
        c("cf-country", "a.test", "/", 200, "-", new(), group="log", want={"cc": "QQ"}, hdrs=["CF-IPCountry: QQ"])
        c("post", "a.test", "/p", 200, "-", new(), group="log", method="POST", hdrs=["Content-Length: 0"])
        c("head", "a.test", "/h", 200, "-", new(), group="log", method="HEAD")
        c("no-ua", "a.test", "/", 200, "-", new(), group="log", ua=None)
        c("ua-quote", "a.test", "/", 200, "-", new(), group="log", ua='x "q" [b] ü', want={"ua": self.quoted_ua()})
        c("host-case", "A.Test", "/", 200, "-", new(), group="log", want={"host": "a.test"})
        c("http10", "a.test", "/", 200, "-", new(), group="log", ver="1.0")
        c("backend-down", "a.test", "/__hpm/x", 503, "-", new(), group="log")
        self.bad_requests()

        c("ban-ip", "a.test", "/", 403, "ban", A % 10)
        c("ban-cidr", "a.test", "/", 403, "ban", "203.0.113.77")
        c("ban-cidr-miss", "a.test", "/", 403, "chal", "203.0.113.200")
        c("ban-v6", "a.test", "/", 403, "ban", "2001:db8:bad::7")
        c("wl-over-ban", "a.test", "/", 200, "-", A % 11)
        c("abuse", "a.test", "/", 403, "abuse", A % 12)
        c("feed", "a.test", "/", 403, "feed", A % 13)
        c("rdns", "a.test", "/", 403, "rdns", A % 14)
        c("asn", "a.test", "/", 403, "asn", A % 65, want={"asn": "AS64500"})
        c("cc-geo", "a.test", "/", 403, "cc", A % 130, want={"cc": "XA"})
        c("cc-header", "a.test", "/", 403, "cc", new(), hdrs=["CF-IPCountry: XA"])
        c("cc-host", "cc.test", "/", 403, "cc", new(), hdrs=["CF-IPCountry: XC"])
        c("trap", "trap.test", "/.env", 403, "trap", new())
        c("url", "url.test", "/search?a=1&kategori=x%2Cy", 403, "url", new())
        c("ua-deny", "a.test", "/", 403, "bot", new(), ua="xx badcompatbot/2")
        c("ua-rule", "a.test", "/", 403, "ua", new(), ua="Compat (rule; deny)")
        c("ua-host", "ua.test", "/", 403, "ua", new(), ua="Foo HostDeny")
        c("ua-path", "ua.test", "/private/a?b=1", 403, "ua", new(), ua="Foo PathDeny")
        c("ua-tarpit", "ua.test", "/slow", 403, "uatp", new(), ua="Foo Tarpit")
        c("google-fake", "a.test", "/", 403, "gfake", new(), ua="Mozilla/5.0 (compatible; Googlebot/2.1)")
        c("bot-host-deny", "botdeny.test", "/", 403, "bot", new(), ua=mk.BOT)
        c("bot-host-chal", "botchal.test", "/", 403, "chal", new(), ua=mk.BOT)
        c("bot-path", "botpath.test", "/no/x", 403, "bot", new(), ua=mk.BOT)
        c("bot-fake", "a.test", "/", 403, "bot", A % 40, ua=mk.BOT)
        e = c("chal-ip", "a.test", "/", 403, "chal", A % 20)
        self.add("rule", "challenge page body (Lua service)", bool(e) and b"/__hpm/" in e["_body"],
                 "" if e else "no event")
        c("chal-ok", "a.test", "/", 200, "chal-ok", A % 20, hdrs=["Cookie: a=b; hpm_c=tok-Compat_1"])
        c("chal-asn", "a.test", "/", 403, "chal", A % 97)
        c("chal-cc", "a.test", "/", 403, "chal", A % 200)
        c("chal-url", "chal.test", "/list?page=123", 403, "chal", new())
        c("chal-ua", "a.test", "/", 403, "chal", new(), ua="UAChallenge")
        c("chal-ua-host", "ua.test", "/", 403, "chal", new(), ua="Hostchal")
        c("chal-ua-path", "ua.test", "/pc/1", 403, "chal", new(), ua="Pathchal")
        for host, path, ua, ip, okn, act, name in (
                ("rl.test", "/ara", UA, A % 50, 2, "rl", "rl-url"), ("rl.test", "/zero", UA, A % 50, 0, "rl", "rl-url-zero"),
                ("rl.test", "/chal", UA + " rlchal", A % 51, 1, "chal", "rl-url-chal"),
                ("a.test", "/", mk.BOT, A % 52, 3, "rl", "rl-bot"), ("a.test", "/", "QuotaCompat", A % 53, 3, "rl", "rl-ua-quota"),
                ("a.test", "/", UA, A % 54, 25, "rl", "rl-ip")):
            for i in range(okn):
                req(host, f"{path}?n={i}", ip, ua=ua)
            c(name, host, path, 403 if act == "chal" or name == "rl-ip" else 429, act, ip, ua=ua)
        c("rl-ip-exempt", "a.test", "/", 200, "-", A % 120)
        self.headers()
        self.absolute()
        self.http2()
        return fp

    def quoted_ua(self):
        """How a UA with quotes is escaped is version business; the parser must return a non-empty single field."""
        class Any(str):
            def __eq__(self, o):
                return isinstance(o, str) and o.startswith("x ") and "b" in o

            def __ne__(self, o):
                return not self == o
            __hash__ = str.__hash__
        return Any("x …")

    def bad_requests(self):
        big = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Big: " + b"a" * 20000 + b"\r\n\r\n"
        for name, data, linger, st in (
                ("bad: garbage", b"\x16\x03\x01garbage\r\n\r\n", 0, 400),
                ("bad: header without colon", b"GET /b1 HTTP/1.1\r\nHost a.test\r\n\r\n", 0, 400),
                ("bad: header too large", big, 0, (400, 431)),      # 431 since 3.2
                ("bad: partial request, client leaves", b"GET /b2 HT", None, 400),
                ("bad: connect, no data, client leaves", b"", None, 400),
                ("bad: connect, no data, timeout", b"", 0, 408),
                ("bad: partial headers, timeout", b"GET /b3 HTTP/1.1\r\nHost: a.test\r\n", 0, 408)):
            n = len(self.sink.lines)
            raw(data, linger=linger)
            ln = self.sink.wait(lambda x: True, n, timeout=4)
            e = parse_line(ln) if ln else None
            if e is None:
                self.add("log", name, False, "line not parsed: " + ln if ln else "no log line")
                continue
            bad = {k: (e[k], v) for k, v in {"ip": "127.0.0.1", "fe": "fe_http", "host": "-", "act": "-"}.items()
                   if e[k] != v}
            if e["st"] not in (st if isinstance(st, tuple) else (st,)):
                bad["st"] = (e["st"], st)
            if not e["method"].startswith("<"):
                bad["method"] = (e["method"], "<BADREQ>")
            self.add("log", name, not bad, f"got, expected: {bad}\n{ln}" if bad else "")
            self.rawout["log " + name] = re.sub(r".*haproxy\[\d+\]: |\[[^\]]*\]", "", ln)

    def headers(self):
        ip = self.fresh()
        req("a.test", "/?t=fwd", ip, hdrs=["X-Hpm-U: spoof", "X-Hpm-BVH: compatbot|a.test"])
        h = Web.seen.get("fwd", ("", {}))[1]
        leak = [k for k in h if k.startswith("x-hpm")]
        self.add("rule", "forwarded headers (XFF set, X-Hpm-* removed)",
                 h.get("x-forwarded-for") == ip and not leak, f"xff={h.get('x-forwarded-for')} leak={leak}")

    def absolute(self):
        """`GET http://host/…`: rules on host+url must still match, the log must still split into host and path."""
        got, _ = req("a.test", "http://a.test/abs/p?t=abs", self.fresh())
        ln, e = self.event("abs")
        self.add("log", "absolute-form URI", bool(e) and (e["host"], e["path"]) == ("a.test", "/abs/p"),
                 f"HTTP {got} {e and (e['host'], e['path'])}\n{ln}")
        got, _ = req("url.test", "http://url.test/search?kategori=a%2Cb&t=abs-url", self.fresh())
        self.add("bypass", "URL rule, absolute-form URI", got == 403, f"HTTP {got}")
        got, _ = req("chal.test", "http://CHAL.test?kategori=a%2Cb&t=abs-noslash", self.fresh())
        ln, e = self.event("abs-noslash")
        # 2.4 refuses this form with 400, which is fine as well
        self.add("log", "absolute-form URI without a path", got == 400 or bool(e) and (e["host"], e["path"]) == ("chal.test", "/"),
                 f"HTTP {got} {e and (e['host'], e['path'])}\n{ln}")
        got, _ = req("ua.test", "http://ua.test/private/x?t=abs-ua", self.fresh(), ua="Foo pathdeny")
        self.add("bypass", "UA + path rule, absolute-form URI", got == 403, f"HTTP {got}")

    def http2(self):
        cf = ["--interface", mk.CF_SRC, "-H", "CF-Connecting-IP: " + self.fresh(), "-A", UA]
        r = curl(f"https://trap.test:{P['h2']}/h2/p?t=h2", "--resolve", f"trap.test:{P['h2']}:127.0.0.1", *cf)
        ln, e = self.event("h2")
        good = bool(e) and (e["host"].split(":")[0], e["path"], e["st"]) == ("trap.test", "/h2/p", 200)
        self.add("log", "HTTP/2 (alpn h2)", good and r.endswith(" 2"), f"{r} {e and (e['host'], e['path'])}\n{ln}")
        path = "/search?kategori=a%2Cb&t="
        r = curl(f"https://url.test:{P['h2']}{path}h2url", "--resolve", f"url.test:{P['h2']}:127.0.0.1",
                 "-H", "Host: url.test", *cf)
        self.add("bypass", "URL rule, HTTP/2 (alpn h2)", r.startswith("403"), r)
        r = curl(f"http://127.0.0.1:{P['http']}{path}h2c", "--http2-prior-knowledge", "-H", "Host: url.test", *cf)
        # 1.8 answers 400 to the cleartext HTTP/2 preface, which is also not a bypass
        self.add("bypass", "URL rule, cleartext HTTP/2 on the HTTP port", not r.startswith("200"), r)

    # -------- runtime API

    def show(self, key, cmd):
        out = self.rt.command(cmd)
        self.rawout[key] = out.replace(self.c["maps"], "<maps>")
        return out

    def status(self, tag, ip, **kw):
        return req("a.test", "/?t=" + tag, ip, **kw)[0]

    def runtime(self, fp):
        g, add, rt = "runtime", self.add, self.rt
        info = dict((ln.split(":", 1) + [""])[:2] for ln in self.show("show info", "show info").splitlines())
        info = {k.strip(): v.strip() for k, v in info.items()}
        need = ("Version", "Pid", "CurrConns", "ConnRate", "SessRate", "Maxconn", "Uptime_sec")
        add(g, "show info fields", all(info.get(k) for k in need) and all(info[k].isdigit() for k in need[1:]),
            {k: info.get(k) for k in need})
        self.version = info.get("Version")
        self.rawout["show info"] = ", ".join(k for k in need if k in info)

        ban, url = rt.path("ban"), rt.path("url_deny")
        lst = rt.command("show map")
        missing = [f for f in sorted(os.listdir(rt.maps)) if f.endswith(".map") and rt.maps + "/" + f not in lst]
        add(g, "show map (list, all panel maps loaded)", not missing, "missing: " + ", ".join(missing) if missing else "")
        self.rawout["show map (list)"] = re.sub(r"\d+", "N", next(ln for ln in lst.splitlines() if ban in ln).replace(self.c["maps"], "<maps>"))

        with open(ban, encoding="utf-8") as f:
            want = [tuple(ln.rstrip("\n").split(" ", 1)) for ln in f]
        cur = rt.entries("ban")
        add(g, "show map <file> (line format)", sorted(cur) == sorted(want), f"{len(cur)} entries, file {len(want)}")
        self.rawout["show map <file>"] = re.sub(r"0x[0-9a-f]+", "0x…", rt.command(f"show map {ban}").splitlines()[-1])

        for name, ok in (("add map", rt.change("add", "ban", "198.51.100.77", "id77") == ""), ("set map", rt.change("set", "ban", "198.51.100.77", "id78") == ""),
                         ("get map", rt.lookup("ban", "198.51.100.77") == "id78"), ("get map, CIDR match", rt.lookup("ban", "203.0.113.9") == "id2"),
                         ("get map, miss", rt.lookup("ban", "8.8.4.4") is None), ("del map", rt.change("del", "ban", "198.51.100.77") == "")):
            add(g, name, ok, "")
        self.rawout["get map hit"] = re.sub(r"0x[0-9a-f]+", "0x…", rt.command(f"get map {ban} 203.0.113.9"))
        self.rawout["get map miss"] = rt.command(f"get map {ban} 8.8.4.4")
        e = self.show("del map, missing key", f"del map {ban} 198.51.100.77")
        add(g, "del map, missing key (error text)", e.startswith("Key not found"), e)
        e = self.show("set map, missing key", f"set map {ban} 198.51.100.77 x")
        add(g, "set map, missing key is an error", bool(e), e)
        e = self.show("show map, unknown file", f"show map {self.c['maps']}/nope.map")
        add(g, "show map, map not loaded (error text)", e.startswith("Unknown map identifier"), e)
        self.show("add map, bad IP key", f"add map {ban} not-an-ip x")
        self.show("add map, bad regex", f"add map {url} (( x")
        add(g, "add map, invalid key is an error", bool(self.rawout["add map, bad IP key"]) and bool(self.rawout["add map, bad regex"]),
            [self.rawout["add map, bad IP key"], self.rawout["add map, bad regex"]])
        self.show("unknown command", "no-such-command")

        # keys that need CLI escaping: they must come back from `show map` exactly as sent
        nasty = [(r"^esc\.test/a\?x=[^&]*;y=\d{2}\\z", "e1"), (r"^esc\.test/b\|(?i:.*?Foo\x20\(x;\x20y\)\+)", "e2"),
                 (r"^esc\.test/c#h<<", "e3"), (r"^esc\.test/tr-ü$", "e4"), (r"^esc\.test/q\"'x", "e5")]
        for k, v in nasty:
            err = rt.change("add", "url_deny", k, v)
            got = dict(rt.entries("url_deny")).get(k)
            d = rt.change("del", "url_deny", k)
            add(g, f"escaping round trip: {k}", (err, got, d) == ("", v, ""), f"add={err} read={got} del={d}")
        self.nasty_lookup()

        # changes count at the next request
        said = rt.change("add", "ban", "198.51.100.42", "s5")
        st = self.status("added", "198.51.100.42")
        add(g, "add map takes effect on the next request", said == "" and st == 403, f"HTTP {st} {said}")
        rt.change("add", "ban", "198.51.100.42", "dup")
        add(g, "a key added twice is listed twice", len([k for k, _ in rt.entries("ban") if k == "198.51.100.42"]) == 2, rt.entries("ban"))
        rt.change("del", "ban", "198.51.100.42")
        while "198.51.100.42" in dict(rt.entries("ban")) and rt.change("del", "ban", "198.51.100.42") == "":
            pass
        st = self.status("removed", "198.51.100.42")
        add(g, "del map takes effect on the next request", st == 200, f"HTTP {st}")
        # the panel sends long lists as many commands in one line; one that is refused does not stop the rest
        line = ";".join([f"add map {ban} 100.64.0.{i} b{i}" for i in range(100)] + [f"del map {ban} 100.65.0.1", f"add map {ban} 100.66.0.1 last"])
        rt.command(line)
        cur = dict(rt.entries("ban"))
        add(g, "many commands in one line (;)", all(cur.get(f"100.64.0.{i}") == f"b{i}" for i in range(100)) and cur.get("100.66.0.1") == "last", f"{len(cur)} entries")
        rt.command(f"clear map {ban}")
        add(g, "clear map", rt.entries("ban") == [], rt.entries("ban")[:3])
        if fp:
            rt.change("add", "fp_ban", fp, "f1")
            st = self.status("fpban", self.fresh(), hdrs=["Accept-Language: tr-TR,tr;q=0.9", "Referer: https://x/"])
            add(g, "fingerprint ban added at run time", st == 403, f"HTTP {st}")
            rt.command("clear map " + rt.path("fp_ban"))
        rt.change("add", "mode", "mode", "deny")
        st = self.status("lock", self.fresh())
        rt.change("set", "mode", "mode", "permit")
        st2 = self.status("permit", "198.51.100.12")
        rt.command("clear map " + rt.path("mode"))
        add(g, "lock / permit mode switched at run time", (st, st2) == (403, 200), (st, st2))

        # a list swapped in one step: the panel does so from HAProxy 2.4 on
        out = rt.command(f"prepare map {ban}")
        m = re.match(r"New version created: (\d+)", out)
        if m:
            rt.command(f"add map @{m.group(1)} {ban} 198.51.100.45 v1")
            early = rt.entries("ban")
            rt.command(f"commit map @{m.group(1)} {ban}")
            add(g, "prepare / commit map", early == [] and rt.entries("ban") == [("198.51.100.45", "v1")], [early, rt.entries("ban")])
        else:
            add("extra", "prepare / commit map", "note", out.splitlines()[0] if out else "")

        # not used by the panel, recorded for the documentation
        out = self.show("show table st_ip", "show table st_ip")
        m = re.search(r"key=(\S+) use=\d+ exp=\d+.*gpc0=\d+ http_req_rate\(60000\)=\d+", out)
        add("extra", "show table format", "ok" if m else "note", "\n".join(out.splitlines()[:2]))
        self.rawout["show table st_ip"] = re.sub(r"0x[0-9a-f]+", "0x…", re.sub(r"=\d+", "=N", "\n".join(sorted(out.splitlines())[:2])))

    def nasty_lookup(self):
        """Decision trace: `get map` with user agents and URLs containing CLI metacharacters."""
        for m, k, v in (("ua_rule_deny", "Compat (rule; deny)", "r1"), ("url_deny", "url.test/search?a;b&kategori=1%2C", "id15"),
                        ("ua_host_deny", r"ua.test|a\b hostdeny", "r2")):
            got = self.rt.lookup(m, k)
            self.add("runtime", f"get map with metacharacters: {k}", got == v, f"got {got!r}")
        # user agents are attacker-controlled: nothing in a looked-up key may run as a second command
        self.rt.lookup("ua_rule_deny", "x;disable server be_http/web;\tdisable server be_https/web")
        st = self.status("inject", self.fresh())
        self.add("runtime", "get map cannot inject a second command", st == 200, f"HTTP {st}")
        self.rt.command("enable server be_http/web")
        self.rt.command("enable server be_https/web")
        t = time.perf_counter()
        for k in ("x <<", "<<", 'a "b', "#x", ""):
            self.rt.lookup("ua_rule_deny", k)
        self.add("runtime", "get map with <<, quote, # or empty key returns at once", time.perf_counter() - t < 1,
                 f"{time.perf_counter() - t:.2f} s")

    def reload(self):
        """SIGUSR2 to our own master: a new worker with another Pid, its maps read from the files."""
        before = after = self.rt.pid()
        with open(self.rt.path("ban"), "w") as f:
            f.write("198.51.100.43 r1\n")
        self.rt.change("add", "ban", "198.51.100.44", "gone")
        self.proc.send_signal(signal.SIGUSR2)
        for _ in range(80):
            time.sleep(0.1)
            try:
                after = self.rt.pid()
            except OSError:
                continue
            if after and after != before:
                break
        st = self.status("reloaded", "198.51.100.43")
        self.add("runtime", "reload: Pid changes, maps are what the files say", bool(after) and after != before and st == 403 and self.rt.entries("ban") == [("198.51.100.43", "r1")],
                 f"pid {before} → {after}, HTTP {st}")

    def regex(self):
        """The panel validates patterns by running `haproxy -c`; valid and invalid patterns must be told apart."""
        at = f"{ROOT}/run/{self.label}/pattern"
        said = []
        for rx in (r"^a\.test/x\?.*k=[^&]*%2C(?:\?|$)", r"^a\.test/(x"):
            with open(at + ".map", "w") as f:
                f.write(rx + " 1\n")
            with open(at + ".cfg", "w") as f:
                f.write("defaults\n    mode http\n    timeout connect 1s\n    timeout client 1s\n    timeout server 1s\nfrontend rxcheck\n    bind 127.0.0.1:9\n"
                        f"    http-request deny if {{ req.hdr(host),map_reg({at}.map) -m found }}\n")
            said.append(self.verdict(at + ".cfg"))
        self.add("config", "pattern check (haproxy -c)", said[0][0] == 0 and said[1][0] != 0, f"good={said[0]} bad={said[1]}")
        self.rawout["invalid regex message"] = said[1][1].replace(ROOT, "")

    def all(self):
        self.sink.lines.clear()
        try:
            self.config()
            self.regex()
            if self.start():
                fp = self.traffic()
                self.runtime(fp)
                self.reload()
        except Exception as e:  # noqa: BLE001  (one broken version must not hide the others)
            import traceback
            self.add("script", "exception", False, traceback.format_exc()[-1500:])
        finally:
            self.stop()
        with open(f"{ROOT}/run/{self.label}/stderr.txt") as f:
            err = [ln.strip() for ln in f if re.search(r"ALERT|panic|segfault|Lua.*error", ln) and "exited with code 143" not in ln]
        self.add("config", "no alerts while running", not err, "; ".join(err[:4]))
        return self


def binaries(names):
    found = {}
    if os.path.exists(mk.SYSTEM):
        out = subprocess.run([mk.SYSTEM, "-v"], stdout=subprocess.PIPE, universal_newlines=True).stdout
        found[re.search(r"version (\d+\.\d+\.\d+)", out).group(1) + "-system"] = mk.SYSTEM
    for p in glob.glob(ROOT + "/*/sbin/haproxy"):
        found[p.split("/")[-3]] = p
    keys = sorted(found, key=lambda s: [int(x) for x in re.findall(r"\d+", s)])
    return [(k, found[k]) for k in keys if not names or k in names or k.startswith(tuple(names))]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("versions", nargs="*")
    ap.add_argument("--raw", action="store_true", help="also print literal answers that differ from the first version")
    ap.add_argument("--maps", help="directory with the maps of a server (*.map); its patterns are compiled too")
    a = ap.parse_args()
    pem = mk.build(ROOT + "/run/web")["pem"]
    start_web(pem)
    sink = LogSink()
    runs = []
    for label, b in binaries(a.versions):
        print("running", label, file=sys.stderr, flush=True)
        runs.append(Run(label, b, sink, a.maps).all())
    names = list(dict.fromkeys((r[0], r[1]) for run in runs for r in run.res))
    table = {run.label: {(r[0], r[1]): r for r in run.res} for run in runs}
    print("| group | check | " + " | ".join(r.label for r in runs) + " |")
    print("|---|---|" + "---|" * len(runs))
    for k in names:
        print(f"| {k[0]} | {k[1].replace('|', chr(92) + '|')} | " + " | ".join(table[r.label].get(k, (0, 0, "not run"))[2] for r in runs) + " |")
    print("\nDetails (failures, notes, config warnings)")
    for run in runs:
        for grp, name, st, d in run.res:
            if st != "ok" or (grp == "config" and d and "WARNING" in d):
                print(f"[{run.label}] {st} {grp}: {name}: {d}")
    if a.raw and runs:
        base = runs[0].rawout
        print("\nLiteral answers")
        for k, v in base.items():
            print(f"* {k}\n    {runs[0].label}: {v!r}")
            for r in runs[1:]:
                if r.rawout.get(k) != v:
                    print(f"    {r.label}: {r.rawout.get(k)!r}")
    with open(ROOT + "/run/results.json", "w") as f:
        json.dump({r.label: {"results": r.res, "raw": r.rawout} for r in runs}, f, indent=1, ensure_ascii=False)
    return 1 if any(r[2] == "FAIL" for run in runs for r in run.res) else 0


if __name__ == "__main__":
    sys.exit(main())
