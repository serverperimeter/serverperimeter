#!/usr/bin/env python3
"""Forward proxy on a unix socket, so that a test instance without a route can download packages.

    proxy.py <socket>

HTTP (absolute URI) and CONNECT. Refuses every address that is not public or that belongs to this host: an instance must
not reach the services of the machine it runs on.
"""
import http.client
import ipaddress
import os
import re
import select
import socket
import socketserver
import subprocess
import sys

OWN = set(re.findall(r"inet6? ([0-9a-f.:]+)", subprocess.check_output(["ip", "-o", "addr"], universal_newlines=True)))


def connect(host, port):
    err = OSError("no address")
    for fam, kind, proto, _, addr in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        if addr[0] in OWN or not ipaddress.ip_address(addr[0]).is_global:
            err = PermissionError("refused: %s is not a public address" % addr[0])
            continue
        s = socket.socket(fam, kind, proto)
        s.settimeout(20)
        try:
            s.connect(addr)
            s.settimeout(None)
            return s
        except OSError as e:
            s.close()
            err = e
    raise err


class Handler(socketserver.StreamRequestHandler):
    def fail(self, code, text):
        self.wfile.write(("HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" % (code, text)).encode())

    def handle(self):
        while self.one():
            pass

    def one(self):
        line = self.rfile.readline(65536).decode("latin-1").split()
        if len(line) != 3:
            return False
        method, target, _ = line
        headers = http.client.parse_headers(self.rfile)
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            try:
                up = connect(host.strip("[]"), int(port))
            except OSError as e:
                self.fail(502, str(e))
                return False
            self.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
            self.tunnel(up)
            return False
        m = re.match(r"http://([^/:]+)(?::(\d+))?(/.*)?$", target)
        if not m or method not in ("GET", "HEAD"):
            self.fail(501, "unsupported")
            return False
        try:
            up = connect(m.group(1), int(m.group(2) or 80))
        except OSError as e:
            self.fail(502, str(e))
            return False
        conn = http.client.HTTPConnection(m.group(1), timeout=120)
        conn.sock = up
        keep = {k: v for k, v in headers.items() if k.lower() not in ("connection", "proxy-connection", "host", "keep-alive")}
        conn.request(method, m.group(3) or "/", headers=dict(keep, Host=m.group(1), Connection="close"))
        r = conn.getresponse()
        head = ["HTTP/1.1 %d %s" % (r.status, r.reason)]
        head += ["%s: %s" % kv for kv in r.getheaders() if kv[0].lower() not in ("connection", "transfer-encoding", "keep-alive")]
        reusable = r.getheader("Content-Length") is not None or method == "HEAD" or r.status in (204, 304)
        head.append("Connection: " + ("keep-alive" if reusable else "close"))
        self.wfile.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1"))
        while True:
            chunk = r.read(262144)
            if not chunk:
                break
            self.wfile.write(chunk)
        conn.close()
        return reusable

    def tunnel(self, up):
        pair = {self.connection: up, up: self.connection}
        while pair:
            for s in select.select(list(pair), [], [], 300)[0] or [None]:
                data = s.recv(262144) if s else b""
                if not data:
                    up.close()
                    return
                pair[s].sendall(data)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def handle_error(self, request, client_address):
        print(sys.exc_info()[1], file=sys.stderr, flush=True)


if __name__ == "__main__":
    os.umask(0o077)
    Server(sys.argv[1], Handler).serve_forever()
