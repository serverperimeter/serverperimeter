"""The GET addresses of the panel, read from its source (rs/src), each with values that make sense on a test server.
A route the tables below know nothing about is an error: a new address must not go untested unnoticed."""
import glob
import os
import re

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "rs", "src")
# not asked: the end of the session, the live feed (a WebSocket) and the visitor's side of the verification (port 6970)
SKIP = {"/logout", "/ws", "/__hpm/nonce", "/__hpm/verify", "/__hpm/t/{token}"}
# what a placeholder becomes; the ones marked True name a record that need not exist, so "not found" is a good answer
VALUES = {"/ip/{ip}": ("1.1.1.1", False), "/api/ip/{ip}": ("1.1.1.1", False), "/api/asn/{asn}": ("AS13335", False), "/api/countries/{cc}": ("DE", False),
          "/api/rdns/ip/{ip}": ("1.1.1.1", False), "/api/rdns/domain/{name}": ("one.one", True), "/api/feeds/enrich/{ip}": ("1.1.1.1", False),
          "/api/ua/pattern/{id}": ("1", True), "/api/cases/{id}": ("1", True), "/api/backup/file/{name}": ("none.json.gz", True),
          "/static/{*path}": ("dist/bundle.wasm", False)}
# the same for names behind a wildcard
RECORDS = {"event/1", "incident/1", "fp/0", "http/1", "robots/gen"}
SITE = "?days=3&ver=all&bot=all&host=a.test"
QUERY = {"/api/stats": "?m=5", "/api/heatmap": "?host=a.test", "/api/history": "?limit=50", "/api/history.csv": "?limit=50", "/api/graph2": "?m=5",
         "/api/graph2/timeline": "?m=5", "/api/graph2/export": "?fmt=gexf&m=5", "/api/dc/search": "?q=hetzner", "/api/google/check": "?ip=8.8.8.8",
         "/api/whitelist/check": "?ip=1.1.1.1", "/api/order/trace": "?ip=1.1.1.1&host=a.test&path=/", "/api/threat/profile": "?ip=1.1.1.1",
         "/api/bots/crawl": "?bot=Googlebot", "/api/bots/robots/gen": "?site=a.test", "/api/ipauto/alerts": "?ip=1.1.1.1"}


def source(name):
    """A source file without its unit tests."""
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read().split("#[cfg(test)]\nmod tests")[0]


def part(name, start, end):
    text = source(name)
    at = text.find(start)
    if at < 0:
        raise SystemExit("routes.py: %s has no %r any more" % (name, start))
    return text[at:text.index(end, at + len(start))]


def words(text):
    return re.findall(r'"([\w/-]+)"', text)


def names_of(name):
    return words(part(name, "pub const NAMES", "];"))


def wildcards():
    """What the routes that take any name answer to: {route: names}. A name with a value of its own in it is a record."""
    lookups = {"ip": [], "asn": [], "ipauto": []}
    for ln in part("ipextra.rs", "pub fn ours", "\n}").splitlines():
        if not ln.rstrip().endswith("=> post,"):
            for kind, given in re.findall(r'\["(ip|asn|ipauto)", (?:_, )?((?:"[\w-]+"(?: \| )?)+)\]', ln):
                lookups[kind] += words(given)
    crawl = part("main.rs", "async fn api_crawl", "Method::POST => matches!")
    threat = part("main.rs", "async fn api_threat", "let defence")
    mysql = re.findall(r'^\s*"([\w/]+)" =>', part("mysqlmon.rs", "fn read(", "\n}"), re.M)
    memory = re.findall(r'"([^"]+)"', part("memory.rs", "for p in [", "] {"))
    deep = re.findall(r'^\s*"(\w+)" =>', part("mem_deep.rs", "pub fn answer", "\n}"), re.M)
    places = {"deep/{src}": ["deep/" + s for s in deep], "proc/{pid}": ["proc/1"], "event/{id}": ["event/1"]}
    return {
        "/api/ip/{ip}/{what}": ["1.1.1.1/" + n for n in lookups["ip"]],
        "/api/asn/{asn}/{what}": ["AS13335/" + n for n in lookups["asn"]],
        "/api/ipauto/{what}": lookups["ipauto"],
        "/api/graph2/{what}": re.findall(r'^\s*"(\w+)" =>', part("graph.rs", "pub fn answer(app: &Arc<App>, what", "\n}"), re.M),
        "/api/threat/{*name}": names_of("threat.rs") + [n for n in words(threat) if not n.endswith("/")] + ["autodefense", "enrich/1.1.1.1", "incident/1"],
        "/api/gb/{*name}": names_of("crawl_reports.rs") + names_of("crawl_links.rs") + words(crawl) + words(part("crawl_out.rs", "false => matches!", "\n")),
        "/api/bots/{*what}": re.findall(r'\("([\w/]+)", None\)', source("botpolicy.rs")) + ["b/Googlebot"],
        "/api/urlguard/{*what}": re.findall(r'\("([\w/]+)", None\)', source("urlguard.rs")),
        "/api/my/{*name}": mysql + ["fp/0", "http/1"],
        "/api/mem/{p}": [n for p in memory for n in places.get(p, [p])],
    }


def requests():
    """[(address, may the record be missing)], sorted."""
    found, wild = {}, wildcards()
    empty = [k for k, v in wild.items() if not v]
    if empty:
        raise SystemExit("routes.py: no names found for %s" % ", ".join(empty))
    used = {"/api/mem/{p}"}                              # made in a loop, not written as a route
    templates = ["/api/mem/{p}"]
    for path in sorted(glob.glob(os.path.join(SRC, "*.rs"))):
        text = source(os.path.basename(path))
        for m in re.finditer(r'\.route\(\s*"([^"]+)",\s*(?:axum::routing::)?(get|post|any)\(((?:(?!\.route\()[^\n])*)', text):
            if m.group(2) != "post" or ").get(" in m.group(3):
                templates.append(m.group(1))
    for t in templates:
        if t in SKIP:
            continue
        if t in wild:
            used.add(t)
            for n in wild[t]:
                a = t[:t.index("{")] + n
                query = SITE if t.startswith("/api/gb/") else ""
                found[a + QUERY.get(a, query)] = n in RECORDS
        elif "{" in t:
            if t not in VALUES:
                raise SystemExit("routes.py: give %s a value in VALUES" % t)
            value, record = VALUES[t]
            found[re.sub(r"\{[^}]*\}", value, t)] = record
        else:
            found[t + QUERY.get(t, "")] = False
    if used != set(wild):
        raise SystemExit("routes.py: no longer in rs/src: %s" % ", ".join(sorted(set(wild) - used)))
    return sorted(found.items())
