"""How much a server takes: requests per second through HAProxy with the panel's rules, and whether the panel keeps up.

    python3 tests/cloud/load.py <server> <load generator> [seconds]

Both are test servers (do.py up). The generator needs wrk. The server has the panel (run.sh main)."""
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import panel  # noqa: E402

GEN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
SAMPLE = r'''
import json, os, subprocess, time
def pid(u): return int(subprocess.check_output(["systemctl", "show", "-p", "MainPID", "--value", u]).decode() or 0)
def cpu(p):
    try:
        f = open("/proc/%d/stat" % p).read().rsplit(")", 1)[1].split(); return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except OSError: return 0
def rss(p):
    try: return int([l for l in open("/proc/%d/status" % p) if l.startswith("VmRSS")][0].split()[1]) // 1024
    except (OSError, IndexError): return 0
panel = pid("serverperimeter")
workers = [int(x) for x in subprocess.run(["pgrep", "-x", "haproxy"], stdout=subprocess.PIPE).stdout.split()]
idle = [int(x) for x in open("/proc/stat").readline().split()[1:]]
print(json.dumps({"t": time.time(), "panel": [cpu(panel), rss(panel)], "haproxy": [sum(map(cpu, workers)), sum(map(rss, workers))],
    "idle": idle[3], "all": sum(idle[:8]), "log": os.path.getsize("/var/log/haproxy.log"),
    "free": int([l for l in open("/proc/meminfo") if l.startswith("MemAvailable")][0].split()[1]) // 1024}))
'''


class Load:
    def __init__(self, server, gen, seconds):
        self.b = panel.Panel(server, "/tmp")
        with open(os.path.join(HERE, "results", server, "state.json")) as f:
            self.b.password = json.load(f)["password"]
        self.b.login()
        self.gen, self.seconds = gen, seconds
        self.ip = self.b.must("hostname -I | cut -d' ' -f1", "address").strip()
        self.b.text("/tmp/load_sample.py", SAMPLE)

    def on_gen(self, cmd):
        return subprocess.run([os.path.join(HERE, "ssh.sh"), self.gen, cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout

    def sample(self):
        return json.loads(self.b.must("python3 /tmp/load_sample.py", "sample").splitlines()[-1])

    def lines(self):
        return int(self.b.must("wc -l < /var/log/haproxy.log", "lines"))

    def seen(self):
        return self.b.call("GET", "/api/rs/status")[1]["requests_in_memory"]

    def run(self, title, path="/", conns=100, during=None):
        a, la, sa = self.sample(), self.lines(), self.seen()
        p = subprocess.Popen([os.path.join(HERE, "ssh.sh"), self.gen, "wrk -t2 -c%d -d%ds --latency -H 'Host: a.test' -H 'User-Agent: %s' 'http://%s%s'" % (conns, self.seconds, GEN_UA, self.ip, path)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        extra = ""
        if during:
            time.sleep(self.seconds / 3)
            extra = during()
        out = p.communicate()[0]
        z, lz, t = self.sample(), self.lines(), time.time()
        while self.seen() - sa < (lz - la) * 0.999 and time.time() - t < 120:
            time.sleep(1)
        behind, sz = time.time() - t, self.seen()
        dt = z["t"] - a["t"]
        rps = float((re.search(r"Requests/sec:\s+([\d.]+)", out) or [0, 0])[1])
        p99 = (re.search(r"99%\s+(\S+)", out) or [0, "?"])[1]
        bad = (re.search(r"Non-2xx or 3xx responses: (\d+)", out) or [0, 0])[1]
        err = (re.search(r"Socket errors: (.*)", out) or [0, ""])[1]
        used = lambda k: round((z[k][0] - a[k][0]) / dt * 100)
        print("%-46s %7.0f req/s  p99 %-8s refused %-7s | log %7d lines, panel %7d, caught up after %3.0f s | CPU%% haproxy %3d panel %3d | MB panel %4d -> %4d, free %d %s %s" % (
            title, rps, p99, bad, lz - la, sz - sa, behind, used("haproxy"), used("panel"), a["panel"][1], z["panel"][1], z["free"], err, extra), flush=True)

    def ban_under_load(self):
        """How long until a new rule turns a visitor away, and how long the login page takes, during the flood."""
        t = time.time()
        r = self.b.add(kind="ip", value=panel.base.CLIENT, duration="1h", note="load")
        while panel.base.request("a.test", "/").status != 403 and time.time() - t < 60:
            time.sleep(0.1)
        took = time.time() - t
        self.b.call("POST", "/api/unban", {"id": r["id"]})
        t = time.time()
        self.b.call("GET", "/api/stats?m=5")
        return "| rule in force after %.1f s, overview in %.1f s" % (took, time.time() - t)


if __name__ == "__main__":
    server, gen = sys.argv[1:3]
    r = Load(server, gen, int(sys.argv[3]) if len(sys.argv) > 3 else 30)
    b, me = r.b, r.on_gen("hostname -I | cut -d' ' -f1").split()[-1]
    b.must("systemctl restart serverperimeter", "restart")
    b.wait_panel()
    r.run("allowed, page of the site")
    r.run("allowed, rules made meanwhile", during=r.ban_under_load)
    rule = b.add(kind="ip", value=me, duration="1h", note="load")["id"]
    time.sleep(2)
    r.run("denied by a rule")
    r.run("denied, 1000 connections", conns=1000, during=r.ban_under_load)
    b.call("POST", "/api/unban", {"id": rule})
