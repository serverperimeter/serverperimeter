"""Stands in for a web server with three sites on 127.0.0.1:9080 (`--web none`). Logs the X-Forwarded-For address."""
import http.server


class Site(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        name = self.headers.get("Host", "").split(":")[0]
        try:
            with open("/var/www/%s/index.html" % name, "rb") as f:
                code, body = (200, f.read()) if self.path.split("?")[0] == "/" and "/" not in name else (404, b"not found\n")
        except OSError:
            code, body = 404, b"no such site\n"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with open("/var/log/gw-origin.log", "a") as f:
            f.write('%s "GET %s%s" %d\n' % (self.headers.get("X-Forwarded-For", "-"), name, self.path, code))

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", 9080), Site).serve_forever()
