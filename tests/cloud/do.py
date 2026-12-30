#!/usr/bin/env python3
"""Test servers at DigitalOcean for tests/cloud. Every server carries the tag gw-test; nothing else is ever touched.

    do.py up [name...]     create the servers of MATRIX that do not exist yet, wait until they are active, write hosts.json
    do.py list             what exists with the tag (name, address, size, age, cost so far)
    do.py down [name...]   destroy the servers with the tag (all, or the named ones) and confirm that they are gone
    do.py key-add|key-del  add or remove the public key gw-test in the account

The token is read from the file $SP_DO_TOKEN_FILE (default /root/.gw-do-token) and never printed.
State (key, known_hosts, hosts.json) lives in $SP_CLOUD_STATE (default /root/.cache/gw-cloud).
"""
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

TAG, REGION, KEYNAME = "gw-test", "fra1", "gw-test"
STATE = os.environ.get("SP_CLOUD_STATE", "/root/.cache/gw-cloud")
KEY = os.path.join(STATE, "id_ed25519")
SMALL, BIG, LOAD = "s-1vcpu-2gb", "s-2vcpu-4gb", "s-4vcpu-8gb"
# name: (image, size, web server, control panel)
MATRIX = {
    "gw-alma9-cpanel": ("almalinux-9-x64", BIG, "apache", "cpanel"),
    "gw-alma8-cpanel": ("almalinux-8-x64", BIG, "apache", "cpanel"),
    "gw-u24-ols": ("ubuntu-24-04-x64", SMALL, "openlitespeed", ""),
    "gw-u22-nginx": ("ubuntu-22-04-x64", SMALL, "nginx", ""),
    "gw-deb13-apache": ("debian-13-x64", SMALL, "apache", ""),
    "gw-rocky9-none": ("rockylinux-9-x64", SMALL, "none", ""),
    "gw-cs9-ols": ("centos-stream-9-x64", SMALL, "openlitespeed", ""),
    "gw-alma10-apache": ("almalinux-10-x64", SMALL, "apache", ""),
    "gw-u26-nginx": ("ubuntu-26-04-x64", SMALL, "nginx", ""),
    "gw-rocky10-nginx": ("rockylinux-10-x64", SMALL, "nginx", ""),
    # for load.py
    "gw-load-server": ("ubuntu-24-04-x64", LOAD, "nginx", ""),
    "gw-load-gen": ("ubuntu-24-04-x64", LOAD, "none", ""),
}


def api(method, path, body=None):
    with open(os.environ.get("SP_DO_TOKEN_FILE", "/root/.gw-do-token")) as f:
        token = f.read().strip()
    req = urllib.request.Request("https://api.digitalocean.com/v2" + path, method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise SystemExit("%s %s: %d %s" % (method, path, e.code, e.read().decode("utf-8", "replace")[:300]))


def servers():
    return api("GET", "/droplets?tag_name=%s&per_page=200" % TAG)["droplets"]


def address(d):
    return next((n["ip_address"] for n in d["networks"]["v4"] if n["type"] == "public"), None)


def key_id(create=False):
    for k in api("GET", "/account/keys?per_page=200")["ssh_keys"]:
        if k["name"] == KEYNAME:
            return k["id"]
    if not create:
        return None
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY):
        subprocess.check_call(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", KEYNAME, "-f", KEY])
    with open(KEY + ".pub") as f:
        return api("POST", "/account/keys", {"name": KEYNAME, "public_key": f.read().strip()})["ssh_key"]["id"]


def up(names):
    kid = key_id(create=True)
    have = {d["name"] for d in servers()}
    for name in names or MATRIX:
        image, size, web, panel = MATRIX[name]
        if name in have:
            continue
        api("POST", "/droplets", {"name": name, "region": REGION, "size": size, "image": image, "ssh_keys": [kid],
                                  "tags": [TAG], "monitoring": False, "ipv6": False, "backups": False})
        print("created %s (%s, %s)" % (name, image, size), flush=True)
    end = time.time() + 600
    while True:
        ds = servers()
        if all(d["status"] == "active" and address(d) for d in ds) or time.time() > end:
            break
        time.sleep(8)
    hosts = {d["name"]: {"ip": address(d), "id": d["id"], "image": d["image"]["slug"], "size": d["size_slug"],
                         "web": MATRIX[d["name"]][2], "panel": MATRIX[d["name"]][3], "status": d["status"]}
             for d in ds if d["name"] in MATRIX}
    with open(os.path.join(STATE, "hosts.json"), "w") as f:
        json.dump(hosts, f, indent=1)
    for n, h in sorted(hosts.items()):
        print("%-18s %-15s %-8s %s" % (n, h["ip"], h["status"], h["image"]))


def show():
    total = 0.0
    for d in sorted(servers(), key=lambda x: x["name"]):
        hours = (time.time() - time.mktime(time.strptime(d["created_at"], "%Y-%m-%dT%H:%M:%SZ")) + time.timezone) / 3600
        cost = max(1, int(hours + 0.999)) * d["size"]["price_hourly"]          # billed per started hour
        total += cost
        print("%-18s %-15s %-12s %-8s %4.1f h  $%.3f" % (d["name"], address(d), d["size_slug"], d["status"], hours, cost))
    print("total so far: $%.2f" % total)


def down(names):
    for d in servers():
        if not names or d["name"] in names:
            api("DELETE", "/droplets/%d" % d["id"])
            print("destroying %s" % d["name"], flush=True)
    end = time.time() + 180
    while time.time() < end:
        left = [d["name"] for d in servers() if not names or d["name"] in names]
        if not left:
            print("gone: no server with the tag %s%s" % (TAG, " and these names" if names else ""))
            return
        time.sleep(6)
    raise SystemExit("still there: %s" % left)


if __name__ == "__main__":
    cmd, rest = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    if cmd == "up":
        up(rest)
    elif cmd == "list":
        show()
    elif cmd == "down":
        down(rest)
    elif cmd == "key-add":
        print("key id %s" % key_id(create=True))
    elif cmd == "key-del":
        k = key_id()
        if k:
            api("DELETE", "/account/keys/%s" % k)
        print("key removed" if k else "no key named %s" % KEYNAME)
    else:
        raise SystemExit(__doc__)
