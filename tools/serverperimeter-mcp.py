#!/usr/bin/env python3
"""ServerPerimeter MCP bridge: stdio on this side, HTTPS to the panel on the other.

For MCP clients that only start local commands, or that cannot accept the panel's certificate.
Reads one JSON-RPC message per line from stdin, POSTs it to <SERVERPERIMETER_URL>/mcp, writes the answer to stdout.
Needs Python 3.8+ and nothing else. Log messages go to stderr.

Environment:
  SERVERPERIMETER_URL   panel address, e.g. https://panel.example.com:6969
  SERVERPERIMETER_KEY   API key (gw_...) created in the panel
"""
import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request

SERVER_ERROR = -32000
PARSE_ERROR = -32700


def log(msg):
    print("serverperimeter-mcp: " + msg, file=sys.stderr, flush=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the key to another address: treat it as an error instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Bridge:
    def __init__(self, url, key, context, timeout):
        self.url = url.rstrip("/")
        if not self.url.endswith("/mcp"):
            self.url += "/mcp"
        self.key, self.timeout, self.version = key, timeout, None
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())

    def post(self, msg):
        """Returns the decoded answer, or None when the panel accepted a message that has no answer."""
        headers = {"Authorization": "Bearer " + self.key, "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream", "User-Agent": "serverperimeter-mcp-bridge/1.0"}
        if self.version:
            headers["MCP-Protocol-Version"] = self.version
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode("utf-8"), headers=headers, method="POST")
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(self.explain(e.code, e.read())) from None
        except urllib.error.URLError as e:
            hint = ""
            if isinstance(e.reason, ssl.SSLError):
                hint = " (use --ca <file> for a private certificate, or --insecure to skip the check)"
            raise RuntimeError("cannot reach %s: %s%s" % (self.url, e.reason, hint)) from None
        except OSError as e:
            raise RuntimeError("connection to %s failed: %s" % (self.url, e)) from None
        if not body.strip():
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError:
            raise RuntimeError("%s did not answer with JSON; check SERVERPERIMETER_URL" % self.url) from None

    @staticmethod
    def explain(code, body):
        try:
            j = json.loads(body.decode("utf-8"))
        except ValueError:
            j = {}
        err = j.get("error") if isinstance(j, dict) else None
        text = err.get("message") if isinstance(err, dict) else j.get("err") if isinstance(j, dict) else None
        if code == 401:
            text = "the panel did not accept the key; check SERVERPERIMETER_KEY"
        elif 300 <= code < 400:
            text = "the address redirects elsewhere; check SERVERPERIMETER_URL"
        return "HTTP %d: %s" % (code, text or "no details")

    def handle(self, line):
        """One input line -> answer to write, or None."""
        try:
            msg = json.loads(line.decode("utf-8"))
        except ValueError:
            return {"jsonrpc": "2.0", "id": None, "error": {"code": PARSE_ERROR, "message": "Parse error"}}
        try:
            out = self.post(msg)
        except RuntimeError as e:
            log(str(e))
            errs = [{"jsonrpc": "2.0", "id": m["id"], "error": {"code": SERVER_ERROR, "message": str(e)}}
                    for m in (msg if isinstance(msg, list) else [msg]) if isinstance(m, dict) and "method" in m and m.get("id") is not None]
            return (errs if isinstance(msg, list) else errs[0]) if errs else None
        if isinstance(msg, dict) and msg.get("method") == "initialize" and isinstance(out, dict):
            self.version = (out.get("result") or {}).get("protocolVersion")
        return out


def main(argv=None):
    p = argparse.ArgumentParser(description="stdio bridge to the ServerPerimeter MCP endpoint. Set SERVERPERIMETER_URL and SERVERPERIMETER_KEY in the environment.")
    p.add_argument("--insecure", action="store_true", help="do not verify the TLS certificate (only on a network you trust)")
    p.add_argument("--ca", metavar="FILE", help="PEM file with the certificate or CA to trust")
    p.add_argument("--timeout", type=float, default=60, help="seconds to wait for one answer (default 60)")
    a = p.parse_args(argv)
    url, key = os.environ.get("SERVERPERIMETER_URL", "").strip(), os.environ.get("SERVERPERIMETER_KEY", "").strip()
    if not url.startswith(("https://", "http://")):
        p.error("SERVERPERIMETER_URL must be set, e.g. https://panel.example.com:6969")
    if not key:
        p.error("SERVERPERIMETER_KEY must be set to an API key from the panel")
    try:
        ctx = ssl.create_default_context(cafile=a.ca)
    except (OSError, ssl.SSLError) as e:
        p.error("cannot read --ca %s: %s" % (a.ca, e))
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        log("TLS certificate is not verified (--insecure)")
    if url.startswith("http://"):
        log("SERVERPERIMETER_URL is not https: the key is sent unencrypted")
    bridge, out = Bridge(url, key, ctx, a.timeout), sys.stdout.buffer
    try:
        for line in iter(sys.stdin.buffer.readline, b""):
            if not line.strip():
                continue
            answer = bridge.handle(line)
            if answer is not None:
                out.write(json.dumps(answer, ensure_ascii=False).encode("utf-8") + b"\n")
                out.flush()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
