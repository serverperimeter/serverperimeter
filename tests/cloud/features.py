"""Checks of panel.py: accounts, keys, MCP, backup, search, Telegram, the memory and MySQL pages, the layers that turn
visitors away, and every GET address. A part of `Panel`, whose tools (`ask`, `call`, `until`, `py`, ...) they use."""
import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import struct
import time
import urllib.parse

import check as cloud
import routes

base, Failed = cloud.base, cloud.Failed
PASSWORD = "gwt-pass-4711"
MYSQL_ON = os.environ.get("SP_MYSQL", "gw-deb13-apache")
CLI = "cd /opt/serverperimeter && SERVERPERIMETER_HOME=/opt/serverperimeter SERVERPERIMETER_CONFIG=/etc/serverperimeter/config.json ./serverperimeter "
# these pass on what another service answered, or did not
UPSTREAM = re.compile(r"/api/ip/[^/]+/(rdap|abuse)$|/api/asn/[^/]+/prefixes$|/api/gb/(gsc/|sitemap)|/api/cf/zones")


def totp(secret):
    """The six digits an authenticator app shows now."""
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[at:at + 4])[0] & 0x7fffffff) % 1000000)


class Features:
    # ---------- tools ----------

    def visit(self, host="a.test", path="/", ua="gw-harness/1.0"):
        return base.request(host, path, headers={"User-Agent": ua}).status

    def becomes(self, status, what, seconds=20, **kw):
        """A rule written to a map bites at the next request; one that needs a reload of HAProxy a moment later."""
        self.until("%s: %d instead of %d" % (what, self.visit(**kw), status), lambda: self.visit(**kw) == status, seconds)

    def new_key(self, name, role, hosts=None):
        return self.ask("POST", "/api/keys", {"op": "create", "name": name, "role": role, "hosts": hosts})["secret"]

    def drop_keys(self):
        for k in self.ask("GET", "/api/keys")["keys"]:
            if k["name"].startswith("gwt."):
                self.ask("POST", "/api/keys", {"op": "revoke", "id": k["id"]})

    def resolved(self, ip):
        """(name, does the name lead back) as the server's own resolver answers."""
        return tuple(self.value("(lambda n: (n, bool(n) and %r in [a[4][0] for a in names(n)]))(name(%r))" % (ip, ip)))

    def countries_loaded(self):
        """The country and operator data, an optional step of the installation; the panel reads it at its start."""
        if self.must("wc -c < /etc/haproxy/asn_names.tsv", "operator names").strip().strip("0"):
            return
        self.must(CLI + "geoip", "country and operator data")
        self.must("systemctl restart serverperimeter", "restart")
        self.wait_panel()

    def sign_in(self, name, password, code="", want=302):
        """Signs in with a name of its own. -> the session cookie"""
        r = base.request("panel", "/login", tls=True, port=6969, method="POST", headers={"Content-Type": "application/x-www-form-urlencoded"},
                         body=urllib.parse.urlencode({"user": name, "password": password, "code": code}))
        if r.status != want:
            raise Failed("%s signs in: %d instead of %d" % (name, r.status, want))
        return (r.headers.get("Set-Cookie") or "").split(";")[0]

    def signed_out(self, cookie):
        r = base.request("panel", "/api/me", tls=True, port=6969, headers={"Cookie": cookie})
        return r.status in (302, 401)

    # ---------- what turns visitors away ----------

    def layer_order(self):
        """The first layer that knows a visitor decides: an address on the allow list with a tool that has a deny rule
        passes, unless the tool is asked about first; a layer that is off asks nobody."""
        order = [l["id"] for l in self.ask("GET", "/api/order")["layers"]]
        first = [x for x in order if x != "ua"]
        first.insert(first.index("wl"), "ua")
        tool = "gwt-order/1.0"
        self.add(kind="ip", value=base.CLIENT, action="allow", duration="1h", note="gwt order")
        rule = self.ask("POST", "/api/ua/rules", {"op": "add", "scope": "contains", "value": "gwt-order", "action": "deny", "force": True})["id"]
        try:
            self.until("the rule did not reach its map", lambda: any("gwt" in k for k in self.running("ua_rule_deny")), 20)
            self.becomes(200, "allow list first", ua=tool)
            self.ask("POST", "/api/order", {"order": first, "off": []})
            self.becomes(403, "tool first", ua=tool)
            steps = {s["id"]: s["result_code"] for s in self.ask("GET", "/api/order/trace?" + urllib.parse.urlencode({"ip": base.CLIENT, "host": "a.test", "path": "/", "ua": tool}))["steps"]}
            if steps["ua"] != "deny" or steps["wl"] != "allow_late":
                raise Failed("the trace says %s" % steps)
            self.ask("POST", "/api/order", {"order": first, "off": ["ua"]})
            self.becomes(200, "the layer switched off", ua=tool)
        finally:
            self.call("POST", "/api/ua/rules", {"op": "delete", "id": rule})
            self.call("POST", "/api/order/reset", {})
            self.clean()
        return "allow list first 200, tool first 403, layer off 200; the trace agrees"

    def rate_limit(self):
        self.ask("POST", "/api/ratelimit", {"enabled": True, "req_per_min": 20, "block_minutes": 1})
        try:
            self.until("the limit does not bite", lambda: 403 in [self.visit(path="/?limit") for _ in range(30)], 20)
            other = self.from_server("a.test")
            if other != "200":
                raise Failed("another address gets %s" % other)
            self.until("the refusals are not in the log as a limit", lambda: [e for e in self.ask("GET", "/api/history?limit=200&act=rl&ip=" + base.CLIENT)["events"]], 15)
        finally:
            self.ask("POST", "/api/ratelimit", {"enabled": False, "req_per_min": 300, "block_minutes": 10})
        self.becomes(200, "the limit off again")
        return "more than 20 a minute refused, another address served, off again"

    def url_protection(self):
        """A limit for one path of one site: the fourth request in a minute gets 429, or the verification page."""
        cfg = lambda: self.must("cat /etc/haproxy/haproxy.cfg", "haproxy.cfg")
        before, ids = cfg(), []
        try:
            for path, action, want in (("/gw-limit", "rl", 429), ("/gw-verify", "chal", 403)):
                j = self.ask("POST", "/api/urlguard/rules", {"host": "a.test", "path": path, "window": 60, "limit": 3, "scope": "ip", "action": action})
                ids.append(j["rule"]["id"])
                self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg", "haproxy.cfg with the protection")
                time.sleep(2)                             # the reload
                got = [self.visit(path=path) for _ in range(6)]
                if want in got[:3] or got[-1] != want:
                    raise Failed("%s: %s" % (path, got))
                if self.visit(host="b.test", path=path) == want or self.visit() != 200:
                    raise Failed("%s: another site or path is limited too" % path)
            if "/__hpm/" not in base.request("a.test", "/gw-verify").body:
                raise Failed("not the verification page")
            listed = [r["id"] for r in self.ask("GET", "/api/urlguard")["rules"]]
            if not set(ids) <= set(listed):
                raise Failed("listed: %s" % listed)
        finally:
            for i in ids:
                self.call("POST", "/api/urlguard/rules/%s/delete" % i, {})
        if "HPM-URLGUARD" in cfg() or cfg() != before:
            raise Failed("haproxy.cfg is not as before")
        return "429 and the verification page from the fourth request on, other sites and paths free; haproxy.cfg as before"

    def agent_rules(self):
        """Rules for tools: refused, asked to verify, only on one site, switched off and deleted."""
        ids = []

        def rule(value, action, **more):
            j = self.ask("POST", "/api/ua/rules", dict({"op": "add", "scope": "contains", "value": value, "action": action}, **more))
            ids.append(j["id"])
            return j["id"]
        try:
            deny = rule("gwt-tool", "deny")
            rule("gwt-asked", "challenge")
            rule("gwt-local", "deny", host="b.test")
            self.becomes(403, "a refused tool", ua="gwt-tool/1.0")
            self.becomes(403, "a tool to verify", ua="gwt-asked/1.0")
            if "/__hpm/" not in base.request("a.test", "/", headers={"User-Agent": "gwt-asked/1.0"}).body:
                raise Failed("not the verification page")
            self.becomes(403, "a tool refused on b.test", ua="gwt-local/1.0", host="b.test")
            for ua in ("gwt-local/1.0", "gw-harness/1.0"):
                if self.visit(ua=ua) != 200:
                    raise Failed("%s is refused on a.test" % ua)
            self.ask("POST", "/api/ua/rules", {"op": "toggle", "id": deny, "enabled": False})
            self.becomes(200, "the rule switched off", ua="gwt-tool/1.0")
            self.ask("POST", "/api/ua/rules", {"op": "toggle", "id": deny, "enabled": True})
            self.becomes(403, "the rule switched on", ua="gwt-tool/1.0")
            self.ask("POST", "/api/ua/rules", {"op": "add", "scope": "nonsense", "value": "x", "action": "deny"}, want=400)
        finally:
            for i in ids:
                self.call("POST", "/api/ua/rules", {"op": "delete", "id": i})
        self.becomes(200, "the rule deleted", ua="gwt-tool/1.0")
        return "refused, asked to verify, one site only, off and on, deleted"

    def country_rules(self):
        """This client's own country: locked against a slip, refused with force, on one site only, freed."""
        self.countries_loaded()

        def country():
            self.visit()
            return next((r["cc"] for r in self.ask("GET", "/api/stats?m=5")["ips"] if r["ip"] == base.CLIENT and re.match("[A-Z]{2}$", r["cc"])), None)
        cc = self.until("the country of this client is not known", country, 30)

        def put(state, want=True, **more):
            j = self.ask("POST", "/api/countries/set", dict({"ccs": [cc], "state": state, "duration": "1h"}, **more))
            if j["ok"] != want:
                raise Failed("%s to %s: %s" % (cc, state, j))
        try:
            put("deny", want=False)
            if self.visit() != 200:
                raise Failed("refused without force")
            put("deny", force=True)
            self.becomes(403, "country refused")
            put("open")
            self.becomes(200, "country open")
            put("chal", force=True)
            self.becomes(403, "country asked to verify")
            if "/__hpm/" not in base.request("a.test", "/").body:
                raise Failed("not the verification page")
            put("open")
            put("deny", host="b.test", force=True)
            self.becomes(403, "country refused on b.test", host="b.test")
            if self.visit() != 200:
                raise Failed("refused on a.test as well")
        finally:
            self.call("POST", "/api/countries/set", {"ccs": [cc], "state": "open", "host": "b.test"})
            self.call("POST", "/api/countries/set", {"ccs": [cc], "state": "open"})
        self.becomes(200, "open again", host="b.test")
        return "%s: locked without force, refused, verified, refused on one site, open again" % cc

    def bot_policy(self):
        """A crawler refused, refused on one site, slowed down; and robots.txt: a crawler that breaks it is noted and,
        when that is switched on, kept out of what the file forbids."""
        bing, spider = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)"
        set_ = lambda **kw: self.ask("POST", "/api/bots/cfg", dict({"name": "Bytespider"}, **kw))
        root = self.docroot("a.test")
        self.must("[ ! -e %s/robots.txt ]" % root, "a robots.txt of the site itself")
        try:
            usual = self.visit(ua=bing)
            self.ask("POST", "/api/bots/policy", {"name": "Bingbot", "policy": "deny"})
            self.becomes(403, "Bingbot refused", ua=bing)
            self.ask("POST", "/api/bots/policy", {"name": "Bingbot", "policy": "default"})
            self.becomes(usual, "Bingbot as before", ua=bing)
            self.ask("POST", "/api/bots/policy", {"name": "Bingbot", "policy": "sometimes"}, want=400)
            set_(hosts={"b.test": "deny"})
            self.becomes(403, "Bytespider refused on b.test", ua=spider, host="b.test")
            if self.visit(ua=spider) != 200:
                raise Failed("Bytespider is refused on a.test")
            set_(hosts={}, rl=3)
            self.until("more than 3 a minute are not refused", lambda: 429 in [self.visit(ua=spider) for _ in range(8)], 20)
            if self.visit() != 200:
                raise Failed("others are slowed down too")
            set_(rl=0)
            self.becomes(200, "Bytespider without a limit", ua=spider)
            # robots.txt
            self.must("printf 'User-agent: *\\nDisallow: /gwt-private/\\n' > %s/robots.txt && chmod 644 %s/robots.txt" % (root, root), "robots.txt")
            self.ask("POST", "/api/bots/robots/refresh", {"site": "a.test"})
            self.until("robots.txt was not read", lambda: [s for s in self.ask("GET", "/api/bots/robots")["sites"] if s["site"] == "a.test" and s["rules"] == 1], 30)
            seen = self.visit(path="/gwt-private/x", ua=spider)
            broke = lambda: [v for v in self.ask("GET", "/api/bots/robots")["violations"] if v["bot"] == "Bytespider" and v["site"] == "a.test"]
            v = self.until("the forbidden request was not noted", broke, 100)[0]
            if seen == 403 or v["n"] < 1 or not any("/gwt-private" in p for p in v["paths"]):
                raise Failed("before it is enforced: %d, noted %s" % (seen, v))
            self.ask("POST", "/api/bots/robots/settings", {"enforce": True})
            self.becomes(403, "the forbidden path", path="/gwt-private/x", ua=spider)
            if self.visit(ua=spider) != 200 or self.visit(path="/gwt-private/x") == 403:
                raise Failed("more than the forbidden path of this crawler is refused")
            self.ask("POST", "/api/bots/robots/settings", {"enforce": False})
            self.until("still enforced", lambda: self.visit(path="/gwt-private/x", ua=spider) != 403, 20)
        finally:
            self.call("POST", "/api/bots/robots/settings", {"enforce": False})
            self.call("POST", "/api/bots/policy", {"name": "Bingbot", "policy": "default"})
            self.call("POST", "/api/bots/cfg", {"name": "Bytespider", "hosts": {}, "rl": 0})
            self.sh("rm -f %s/robots.txt" % root)
            self.call("POST", "/api/bots/robots/refresh", {"site": "a.test"})
        return "refused, refused on one site, 429 above 3 a minute; a broken robots.txt noted, then enforced"

    # ---------- who may do what ----------

    def users(self):
        """Three roles, a user with one site, the second factor, a new password, a locked account, signing out."""
        change = lambda **j: self.ask("POST", "/api/users", j)
        known = lambda: {u["name"]: u for u in self.ask("GET", "/api/users")["users"]}

        def drop():
            for name, u in known().items():
                if name.startswith("gwt-"):
                    change(op="delete", id=u["id"])
        drop()
        try:
            for name, role, hosts in (("gwt-viewer", "viewer", None), ("gwt-operator", "operator", None), ("gwt-site", "operator", ["a.test"])):
                change(op="create", name=name, password=PASSWORD, role=role, hosts=hosts)
            for wrong in ({"name": "gwt-x", "password": "short", "role": "viewer"}, {"name": "gwt x", "password": PASSWORD, "role": "viewer"}, {"name": "gwt-x", "password": PASSWORD, "role": "king"}, {"name": "gwt-viewer", "password": PASSWORD, "role": "viewer"}):
                self.ask("POST", "/api/users", dict(wrong, op="create"), want=400)
            who = known()
            self.ask("POST", "/api/users", {"op": "delete", "id": who["admin"]["id"]}, want=400)
            # roles
            viewer, operator, site = [self.sign_in(n, PASSWORD) for n in ("gwt-viewer", "gwt-operator", "gwt-site")]
            rule = {"kind": "ip", "value": "198.18.8.20", "duration": "1h", "note": "gwt users"}
            self.ask("GET", "/api/bans", cookie=viewer)
            self.ask("POST", "/api/ban", rule, want=403, cookie=viewer)
            self.ask("POST", "/api/ban", rule, cookie=operator)
            if self.last_audit("add")[1] != "gwt-operator":
                raise Failed("the rule is not noted as the operator's")
            for path, body in (("/api/mode", {"mode": "deny"}), ("/api/users", {"op": "delete", "id": who["gwt-viewer"]["id"]}), ("/api/ratelimit", {"enabled": True})):
                self.ask("POST", path, body, want=403, cookie=operator)
            # one site only
            self.visit(), self.visit(host="b.test")
            self.until("no traffic of a.test for its user", lambda: [h["host"] for h in self.ask("GET", "/api/stats?m=5", cookie=site)["hosts"]] == ["a.test"], 15)
            for path in ("/api/history", "/api/users", "/api/order", "/api/setup", "/api/backup/list"):
                self.ask("GET", path, want=403, cookie=site)
            self.ask("POST", "/api/ban", rule, want=403, cookie=site)
            self.ask("POST", "/api/ban", {"kind": "url", "value": "/gwt-own", "host": "b.test", "duration": "1h", "note": "gwt users"}, want=403, cookie=site)
            j = self.ask("POST", "/api/ban", {"kind": "url", "value": "/gwt-own", "host": "a.test", "duration": "1h", "note": "gwt users"}, cookie=site)
            self.becomes(403, "the rule of the site's user", path="/gwt-own")
            if {r["host"] for r in self.ask("GET", "/api/bans", cookie=site)} != {"a.test"}:
                raise Failed("the site's user sees rules of others")
            self.ask("POST", "/api/unban", {"id": j["id"]}, cookie=site)
            # the second factor
            secret = re.search(r"secret=([A-Z2-7]+)", self.ask("POST", "/api/me/totp", {"op": "enable"}, cookie=operator)["otpauth_uri"]).group(1)
            self.ask("POST", "/api/me/totp", {"op": "confirm", "code": "abcdef"}, want=400, cookie=operator)
            self.ask("POST", "/api/me/totp", {"op": "confirm", "code": totp(secret)}, cookie=operator)
            self.sign_in("gwt-operator", PASSWORD, want=401)
            operator = self.sign_in("gwt-operator", PASSWORD, totp(secret))
            if not known()["gwt-operator"]["totp"]:
                raise Failed("the second factor is not shown")
            self.ask("POST", "/api/me/totp", {"op": "disable", "code": totp(secret)}, cookie=operator)
            # a new password, a locked account, signing out
            change(op="password", id=who["gwt-viewer"]["id"], password=PASSWORD + "-new")
            self.sign_in("gwt-viewer", PASSWORD, want=401)
            viewer = self.sign_in("gwt-viewer", PASSWORD + "-new")
            change(op="update", id=who["gwt-operator"]["id"], disabled=True)
            if not self.signed_out(operator):
                raise Failed("a locked account keeps its session")
            base.request("panel", "/logout", tls=True, port=6969, headers={"Cookie": viewer})
            if not self.signed_out(viewer):
                raise Failed("still signed in after signing out")
        finally:
            drop()
            self.clean()
        return "viewer, operator, one-site user kept to what they may; second factor; new password; locked; signed out"

    def api_keys(self):
        """Keys and accounts from the panel and from the command line."""
        try:
            key = self.new_key("gwt.viewer", "viewer")
            self.ask("GET", "/api/stats?m=5", key=key)
            self.ask("POST", "/api/ban", {"kind": "ip", "value": "198.18.8.30", "duration": "1h", "note": "gwt keys"}, want=403, key=key)
            self.ask("POST", "/api/keys", {"op": "create", "name": "gwt.child", "role": "viewer"}, want=403, key=key)
            self.ask("GET", "/api/stats?m=5", want=401, key="gw_nosuchkey")
            made = self.must(CLI + "key add gwt.cli --role operator", "key add")
            cli = re.search(r"^key (\d+) \(gwt\.cli, operator\): (\S+)", made, re.M)
            j = self.ask("POST", "/api/ban", {"kind": "ip", "value": "198.18.8.31", "duration": "1h", "note": "gwt keys"}, key=cli.group(2))
            self.both("ban", "198.18.8.31", "id%d" % j["id"])
            shown = {k["name"]: k for k in self.ask("GET", "/api/keys")["keys"]}
            if "secret" in json.dumps(shown) or cli.group(2) in json.dumps(shown) or not shown["gwt.cli"]["last_used"]:
                raise Failed("the list of keys: %s" % shown)
            self.must(CLI + "key revoke " + cli.group(1), "key revoke")
            self.ask("GET", "/api/stats?m=5", want=401, key=cli.group(2))
            self.drop_keys()
            self.ask("GET", "/api/stats?m=5", want=401, key=key)
            self.must(CLI + "user add gwt-cli --role viewer --password " + PASSWORD, "user add")
            self.sign_in("gwt-cli", PASSWORD)
            if "gwt-cli" not in self.must(CLI + "user list", "user list"):
                raise Failed("user list does not name the user")
            self.must(CLI + "user passwd gwt-cli --password %s-2" % PASSWORD, "user passwd")
            self.sign_in("gwt-cli", PASSWORD + "-2")
            self.must(CLI + "user del gwt-cli", "user del")
            if self.sh(CLI + "user del admin")[0] == 0:
                raise Failed("the last administrator was deleted")
        finally:
            self.drop_keys()
            self.sh(CLI + "user del gwt-cli")
            self.clean()
        return "a key reads, writes by its role, ends when revoked; keys and accounts from the command line"

    def mcp(self):
        """The interface for agents: the list of tools by role, questions, a rule made and taken back, its switch."""
        self.licensed()

        def rpc(method, params=None, key=None, want=200, cookie=None):
            headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
            headers.update({"Authorization": "Bearer " + key} if key else {"Cookie": cookie})
            r = base.request("panel", "/mcp", tls=True, port=6969, method="POST", headers=headers, body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}), timeout=60)
            if r.status != want:
                raise Failed("%s: %d instead of %d: %s" % (method, r.status, want, r.body[:200]))
            return json.loads(r.body)

        def tool(key, name, fails=False, **args):
            r = rpc("tools/call", {"name": name, "arguments": args}, key)
            if "result" not in r or bool(r["result"].get("isError")) != fails:
                raise Failed("%s %s: %s" % (name, args, str(r)[:300]))
            return r["result"].get("structuredContent")
        before = self.ask("GET", "/api/mcp/settings")
        try:
            self.ask("POST", "/api/mcp/settings", {"enabled": True, "writes": True})
            viewer, operator = self.new_key("gwt.mcp-viewer", "viewer"), self.new_key("gwt.mcp-operator", "operator")
            if "serverInfo" not in rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "gwt", "version": "1"}}, viewer)["result"]:
                raise Failed("no introduction")
            names = {k: {t["name"] for t in rpc("tools/list", key=k)["result"]["tools"]} for k in (viewer, operator)}
            if not {"get_status", "check_ip", "list_rules"} <= names[viewer] or "block" in names[viewer] or not {"block", "undo", "unblock"} <= names[operator] or "set_global_mode" in names[operator]:
                raise Failed("tools: %s" % list(names.values()))
            rpc("tools/list", cookie=self.cookie, want=403)
            rpc("tools/list", key="gw_nosuchkey", want=401)
            self.visit(path="/gwt-mcp")
            if tool(viewer, "get_status")["traffic"]["requests"] < 1:
                raise Failed("no requests in the status")
            self.until("the request is not found", lambda: "gw-harness" in json.dumps(tool(viewer, "search_requests", path="/gwt-mcp")), 15)
            tool(viewer, "list_sites")
            tool(viewer, "check_ip", ip=base.CLIENT, user_agent="curl/8")
            tool(operator, "search_requests", fails=True)
            if tool(operator, "block", kind="ip", value="198.18.8.40", action="deny", reason="gwt mcp", dry_run=True)["applied"] or "198.18.8.40" in self.running("ban"):
                raise Failed("a dry run made a rule")
            done = tool(operator, "block", kind="ip", value="198.18.8.40", action="deny", reason="gwt mcp")
            self.both("ban", "198.18.8.40", "id%d" % done["rule_id"])
            tool(viewer, "list_rules")
            tool(operator, "block", fails=True, kind="ip", value="127.0.0.1", action="deny", reason="gwt mcp")
            tool(operator, "undo", audit_id=done["audit_id"], reason="gwt mcp")
            self.both("ban", "198.18.8.40", present=False)
            self.ask("POST", "/api/mcp/settings", {"writes": False})
            if "block" in {t["name"] for t in rpc("tools/list", key=operator)["result"]["tools"]}:
                raise Failed("tools that write are listed though they are off")
            self.drop_keys()
            rpc("tools/list", key=viewer, want=401)
        finally:
            self.drop_keys()
            self.call("POST", "/api/mcp/settings", {k: before[k] for k in ("enabled", "writes") if k in before})
            for r in self.api("GET", "/api/bans?all=1"):
                if r["value"] == "198.18.8.40":
                    self.api("POST", "/api/unban", {"id": r["id"]})
            self.call("POST", "/api/licence", {"remove": True})
        return "%d tools for a viewer, %d for an operator; questions answered; a rule tried, made and taken back; writing switched off" % (len(names[viewer]), len(names[operator]))

    # ---------- backup, search, messages ----------

    def backup(self):
        """A backup downloaded, the settings changed, the backup put back: rules and settings are those of the backup."""
        def send(path, body, kind="application/json"):
            return base.request("panel", path, tls=True, port=6969, method="POST", body=body, headers={"Cookie": self.cookie, "Content-Type": kind, "X-SP-Lang": "tr"}, timeout=120)

        def preview(data, want=200):
            r = send("/api/backup/preview", b'--gwt\r\nContent-Disposition: form-data; name="file"; filename="b.json.gz"\r\nContent-Type: application/gzip\r\n\r\n' + data + b"\r\n--gwt--\r\n", "multipart/form-data; boundary=gwt")
            if r.status != want:
                raise Failed("preview: %d %s" % (r.status, r.body[:200]))
            return json.loads(r.body)
        self.ask("POST", "/api/challenge", {"difficulty": 13})
        kept = self.add(kind="ip", value="198.18.8.50", duration="24h", note="gwt backup")
        try:
            r = send("/api/backup/export", "{}")
            if r.status != 200 or "attachment" not in (r.headers.get("Content-Disposition") or ""):
                raise Failed("download: %d" % r.status)
            doc = json.loads(gzip.decompress(r.raw).decode())
            if "secrets" in doc["sections"] or "users" in doc["sections"] or "198.18.8.50" not in json.dumps(doc["sections"]["rules"]):
                raise Failed("what is in the backup: %s" % sorted(doc["sections"]))
            self.ask("POST", "/api/unban", {"id": kept["id"]})
            self.ask("POST", "/api/challenge", {"difficulty": 18})
            self.add(kind="ip", value="198.18.8.51", duration="24h", note="gwt backup")
            preview(b"not a backup", want=400)
            self.ask("POST", "/api/backup/restore", {"token": "nosuchtoken", "sections": ["rules"], "mode": "replace"}, want=410)
            j = preview(r.raw)
            if not {"rules", "protection"} <= {s["id"] for s in j["sections"]}:
                raise Failed("the preview: %s" % j["sections"])
            done = self.ask("POST", "/api/backup/restore", {"token": j["token"], "sections": ["rules", "protection"], "mode": "replace"}, timeout=120)
            if done["problems"] or not done["copy"]:
                raise Failed("putting it back: %s" % done)
            self.both("ban", "198.18.8.50")
            self.both("ban", "198.18.8.51", present=False)
            if self.ask("GET", "/api/challenge")["difficulty"] != 13:
                raise Failed("the setting is not that of the backup")
            # the state before was kept on the server
            if done["copy"] not in [f["name"] for f in self.ask("GET", "/api/backup/list")["files"]]:
                raise Failed("the copy made before is not listed")
            x = base.request("panel", "/api/backup/file/" + done["copy"], tls=True, port=6969, headers={"Cookie": self.cookie})
            if x.status != 200 or "198.18.8.51" not in gzip.decompress(x.raw).decode():
                raise Failed("the copy made before: %d" % x.status)
            self.must("haproxy -c -q -f /etc/haproxy/haproxy.cfg && systemctl is-active -q haproxy", "HAProxy afterwards")
        finally:
            self.call("POST", "/api/challenge", {"difficulty": 16})
            self.clean()
        return "%d bytes downloaded; rules and settings back as in it; the state before kept and downloadable" % len(r.raw)

    def history(self):
        """The search through the log, also in rotated and packed files, its table, and the search in the audit log."""
        run, old = "gwt%d" % time.time(), "/var/log/haproxy.log-2999010100"
        look = lambda want=200, **q: self.ask("GET", "/api/history?" + urllib.parse.urlencode(q), want=want)
        try:
            for i in range(3):
                self.visit(path="/%s/%d?n=%d" % (run, i, i))
            self.visit(host="b.test", path="/%s/x" % run)
            self.log([{"ip": "203.0.113.77", "host": "a.test", "uri": "/%s/broken" % run, "st": 503}])
            self.py("import gzip\ndef with_(f, text):\n    f.write(text); f.close()\nt = time.time() - 3 * 86400\nwith_(gzip.open(%r, 'wt'), line(t, '203.0.113.78', 'a.test', '/%s/old', start='Jan  1 00:00:00 h '))\n"
                    "open(%r, 'w').write(line(t + 60, '203.0.113.79', 'a.test', '/%s/later', start='Jan  1 00:00:00 h '))\nimport os; os.utime(%r, (t, t))" % (old + "2.gz", run, old + "1", run, old + "2.gz"))
            self.until("my requests are not found", lambda: len(look(path="/" + run)["events"]) >= 5, 15)
            since = time.time() - 600
            for q, n in (({"host": "a.test"}, 4), ({"host": "b.test"}, 1), ({"ip": base.CLIENT + "/32"}, 4), ({"ip": "203.0.113.0/24"}, 1), ({"status": "5xx"}, 1), ({"status": "503", "host": "b.test"}, 0)):
                got = look(path="/" + run, **dict(q, **{"from": since}))["events"]
                if len(got) != n:
                    raise Failed("%s: %d instead of %d" % (q, len(got), n))
            got = look(path="/" + run, **{"from": time.time() - 4 * 86400})["events"]
            if not {"203.0.113.78", "203.0.113.79"} <= {e["ip"] for e in got} or [e["ts"] for e in got] != sorted(e["ts"] for e in got):
                raise Failed("rotated files: %s" % [(e["ip"], e["ts"]) for e in got])
            if len(look(path="/" + run, limit=2)["events"]) != 2 or not look(path="/" + run, limit=2)["truncated"]:
                raise Failed("a short list does not say that there is more")
            look(want=400, status="abc")
            x = base.request("panel", "/api/history.csv?path=/" + run, tls=True, port=6969, headers={"Cookie": self.cookie}, timeout=60)
            if x.status != 200 or not x.body.lstrip("\ufeff").startswith("time,ts,ip,") or "/%s/broken" % run not in x.body or x.headers.get("X-SP-Truncated") != "0":
                raise Failed("the table: %d %s" % (x.status, x.body[:200]))
            self.add(kind="ip", value="198.18.8.60", duration="1h", note="gwt audit")
            for q, ok in (("action=add&q=198.18.8.60", True), ("action=add&actor=admin&limit=1", True), ("q=198.18.8.61", False)):
                if bool(self.ask("GET", "/api/audit?" + q)["items"]) != ok:
                    raise Failed("audit log, %s" % q)
        finally:
            self.sh("rm -f %s1 %s2.gz" % (old, old))
            self.clean()
        return "by site, address, network, status and time; a rotated and a packed file; the table; the audit log"

    def telegram(self):
        """The bot against a stand-in for Telegram: commands of who may give them, once each; alerts; watch rules."""
        S, W = "/api/alerts/settings", "/api/alerts/watch"
        was = self.ask("GET", S)
        self.start_sink()

        def told():
            return [x["body"]["text"] for x in self.sink() if x["kind"] == "telegram"]

        def write(*messages):
            """Messages people wrote: (text, who, seconds ago)."""
            now = self.value("int(time.time())")
            self.text("/tmp/gw-updates.json", json.dumps([{"update_id": n, "message": {"message_id": n, "date": now - ago, "text": text, "chat": {"id": -100200}, "from": {"id": who, "username": "u%d" % who}}}
                                                          for n, (text, who, ago) in enumerate(messages, self.next_update)]))
            self.next_update += len(messages)
        self.next_update = 1000
        limits = {"rps": 100000, "err5_pct": 100, "single_ip_rpm": 100000, "anomaly_factor": 1000}
        try:
            self.py("db.conn().execute(\"DELETE FROM settings WHERE key = 'telegram_offset'\")")
            self.ask("POST", S, {"telegram_token": "123456:" + "A" * 30, "chat_id": "-100200", "allowed_user_ids": [7], "enabled": True, "thresholds": limits})
            if "A" * 30 in json.dumps(self.ask("GET", S)):
                raise Failed("the settings show the token")
            if not self.ask("POST", "/api/alerts/test", {})["ok"] or len(told()) != 1:
                raise Failed("the test message did not arrive: %s" % told())
            self.ask("POST", "/api/alerts/send", {"text": "gwt hello"})
            self.ask("POST", "/api/alerts/send", {"text": " "}, want=400)
            write(("/ban 198.18.8.72 1h", 8, 0), ("/ban 198.18.8.73 1h", 7, 1000), ("/ban 198.18.8.71 1h", 7, 0), ("/ban 127.0.0.1", 7, 0), ("/help", 7, 0), ("/stats 5", 7, 0), ("/top", 7, 0),
                  ("/health", 7, 0), ("/anomalies", 7, 0))
            self.until("not every command was answered", lambda: len(told()) >= 9, 40)
            text = "\n".join(told())
            rules = {r["value"]: r for r in self.api("GET", "/api/bans?all=1") if r["value"].startswith("198.18.8.7") or r["value"] == "127.0.0.1"}
            if "gwt hello" not in text or "/unban <id>" not in text or list(rules) != ["198.18.8.71"] or rules["198.18.8.71"]["created_by"] != "telegram":
                raise Failed("rules %s, answers %s" % (list(rules), text[:600]))
            self.both("ban", "198.18.8.71")
            write(("/unban %d" % rules["198.18.8.71"]["id"], 7, 0))
            self.until("/unban did nothing", lambda: "198.18.8.71" not in self.running("ban"), 30)
            # a watch rule and an alert
            self.ask("POST", W, {"rules": [{"query": "path:/gwt-watch", "name": "gwt watch", "cooldown_s": 30}]})
            self.ask("POST", W, {"rules": [{"query": ""}]}, want=400)
            time.sleep(3)
            self.visit(path="/gwt-watch")
            self.until("the watch rule said nothing", lambda: any("gwt watch" in t for t in told()), 45)
            self.ask("POST", S, {"thresholds": dict(limits, single_ip_rpm=10)})

            def alarm():
                for _ in range(15):
                    self.visit(path="/gwt-busy")
                return any("🚨" in t and base.CLIENT in t for t in told())
            self.until("no alert for a busy address", alarm, 75)
            # a restart: no command is carried out again, though the stand-in still offers it to whoever asks from the start
            n = sum("198.18.8.71" in t for t in told())
            self.must("systemctl restart serverperimeter", "restart")
            self.wait_panel()
            time.sleep(6)
            if self.value("db.get_setting('telegram_offset')")["offset"] != self.next_update or sum("198.18.8.71" in t for t in told()) != n:
                raise Failed("commands were carried out again after a restart")
        finally:
            self.call("POST", W, {"rules": []})
            self.call("POST", S, {"telegram_token_clear": True, "enabled": was["enabled"], "chat_id": was["chat_id"], "allowed_user_ids": was["allowed_user_ids"], "thresholds": was["thresholds"]})
            self.sh("pkill -f '[g]w-sink.py'; rm -f /tmp/gw-updates.json")
            for r in self.api("GET", "/api/bans?all=1"):
                if r["value"].startswith("198.18.8.7"):
                    self.api("POST", "/api/unban", {"id": r["id"]})
        return "commands answered, strangers and old ones ignored, nothing twice; a test message, a watch rule, an alert"

    # ---------- the pages about the server ----------

    def memory_page(self):
        """The memory page: its numbers are the server's, a process is ended by number and start only, its switch."""
        self.licensed()
        try:
            o = self.ask("GET", "/api/mem/overview")
            total = int(self.must("awk '/^MemTotal/{print int($2 / 1024)}' /proc/meminfo", "memory"))
            if abs(o["total_mb"] - total) > 1 or abs(o["nproc"] - int(self.must("ls -d /proc/[0-9]* | wc -l", "processes"))) > 15:
                raise Failed("overview: %s MB, %s processes" % (o["total_mb"], o["nproc"]))
            self.ask("GET", "/api/mem/groups?by=user")
            pid = int(self.must("setsid -f sleep 7777 > /dev/null 2>&1; sleep 0.5; pgrep -nx sleep", "a process"))
            self.until("the process is not found", lambda: self.call("GET", "/api/mem/proc/%d" % pid)[0] == 200, 40)
            start = self.ask("GET", "/api/mem/proc/%d" % pid)["start"]
            self.ask("POST", "/api/mem/kill", {"pid": pid, "start": start + 1}, want=404)
            self.must("kill -0 %d" % pid, "the process after a wrong start time")
            self.ask("POST", "/api/mem/kill", {"pid": pid, "start": start})
            self.until("the process still runs", lambda: self.sh("kill -0 %d" % pid)[0] != 0, 10)
            me = int(self.must("systemctl show -p MainPID --value serverperimeter", "pid"))
            self.ask("POST", "/api/mem/kill", {"pid": me, "start": self.ask("GET", "/api/mem/proc/%d" % me)["start"]}, want=400)
            self.ask("POST", "/api/mem/snapshot", {"note": "gwt"})
            self.ask("POST", "/api/plugins", {"memory": False})
            self.ask("GET", "/api/mem/overview", want=404)
            self.ask("POST", "/api/plugins", {"memory": True})
            self.ask("GET", "/api/mem/overview")
        finally:
            self.sh("pkill -f '[s]leep 7777'")
            self.call("POST", "/api/plugins", {"memory": True})
            self.call("POST", "/api/licence", {"remove": True})
        self.ask("GET", "/api/mem/overview", want=402)
        return "%d MB; a process ended by number and start, the panel itself protected; off and on; 402 without a licence" % total

    def mysql_page(self):
        """Without MySQL the page is hidden. With it (one server, see SP_MYSQL): a running query seen and ended, a table
        listed."""
        def hidden():
            page = base.request("panel", "/", tls=True, port=6969, headers={"Cookie": self.cookie}).body
            return "mysql" in re.search(r'data-hidden-tabs="([^"]*)"', page).group(1).split(",")
        there = self.sh("ls /usr/sbin/mysqld /usr/libexec/mysqld /usr/sbin/mariadbd /usr/libexec/mariadbd 2>/dev/null | grep -q .")[0] == 0
        if not there:
            if not hidden():
                raise Failed("the page is shown without MySQL")
            if self.inst != MYSQL_ON:
                return "no MySQL here: the page is hidden"
            self.must("if command -v apt-get >/dev/null; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q mariadb-server; else dnf install -y -q mariadb-server; fi && systemctl enable --now mariadb && "
                      "systemctl restart serverperimeter", "MariaDB")
            self.wait_panel()
        self.licensed()
        try:
            if hidden():
                raise Failed("the page is hidden though MySQL is here")
            self.must("mysql -e \"CREATE DATABASE IF NOT EXISTS gwt; CREATE TABLE IF NOT EXISTS gwt.things (id INT PRIMARY KEY, name VARCHAR(20)); INSERT IGNORE INTO gwt.things VALUES (1, 'x')\"", "a database")
            self.must("setsid -f mysql -e 'SELECT SLEEP(300), 4711' > /dev/null 2>&1; sleep 1", "a long query")
            mine = lambda: [r["id"] for r in self.ask("GET", "/api/my/live")["rows"] if "4711" in str(r["info"]) and "SLEEP" in str(r["info"]).upper()]
            conn = self.until("the long query is not seen", mine, 15)[0]
            self.ask("POST", "/api/my/kill", {"id": 999999999}, want=404)
            self.ask("POST", "/api/my/kill", {"id": conn})
            self.until("the long query still runs", lambda: not mine(), 10)
            if "things" not in json.dumps(self.ask("GET", "/api/my/tables")):
                self.must("systemctl restart serverperimeter", "restart")     # the list of tables is kept for ten minutes
                self.wait_panel()
                self.until("the table is not listed", lambda: "things" in json.dumps(self.ask("GET", "/api/my/tables")), 20)
            self.ask("GET", "/api/my/advisor")
            if self.last_audit("kill_query")[1] != "admin":
                raise Failed("the end of the query is not in the audit log")
        finally:
            self.sh("mysql -e 'DROP DATABASE IF EXISTS gwt'")
            self.call("POST", "/api/licence", {"remove": True})
        return "%s; a long query seen and ended, a table listed" % ("MySQL was here" if there else "hidden without MySQL, shown after it was installed")

    def every_route(self):
        """Every GET address of rs/src answers: no server error, and none that nobody answers."""
        self.licensed()
        bad, refused, slow = [], [], []
        # these ask a program that is not on every server
        absent = {"/api/mem/deep/" + n: self.sh("command -v %s" % p)[0] != 0 for n, p in (("mysql", "mysql"), ("redis", "redis-cli"), ("redis_keys", "redis-cli"))}
        asked = routes.requests()
        no_mysql = self.call("GET", "/api/my/live")[0] != 200
        try:
            for path, record in asked:
                if absent.get(path) or (no_mysql and path.startswith("/api/my/")):
                    continue
                t = time.time()
                try:
                    r = base.request("panel", path, tls=True, port=6969, headers={"Cookie": self.cookie, "X-SP-Lang": "tr"}, timeout=90)
                except OSError as e:
                    bad.append("%s: %s" % (path, e))
                    continue
                if time.time() - t > 10:
                    slow.append("%s %.0f s" % (path, time.time() - t))
                if r.status >= 500 and not (r.status == 502 and UPSTREAM.search(path)):
                    bad.append("%s: %d %s" % (path, r.status, r.body[:300]))
                elif r.status in (404, 405) and not record and not (path.startswith("/api/gb/gsc/") and "Search Console" in r.body):
                    bad.append("%s: %d %s" % (path, r.status, r.body[:300]))
                elif r.status >= 400 and not record:
                    refused.append("%s %d" % (path, r.status))
            self.wait_panel(10)                          # it still runs, and no session was lost
        finally:
            self.call("POST", "/api/licence", {"remove": True})
        for what, found in (("GET addresses refused", refused), ("GET addresses slower than 10 s", slow)):
            if found:
                self.note("%s: %s" % (what, ", ".join(found)))
        if bad:
            raise Failed("%d of %d: %s" % (len(bad), len(asked), " | ".join(bad)))
        return "%d addresses%s" % (len(asked), ", those about MySQL left out" if no_mysql else "")
