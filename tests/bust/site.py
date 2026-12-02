# Test site for `flagscan bust`: hidden admin folder, backup zip, header flag, vhost, fuzzable parameter, soft-404 mode.
import http.server, io, zipfile, sys, socketserver
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("site/flag.txt", "flag{zip_in_backup}\n")
ZIP = buf.getvalue()
SOFT = len(sys.argv) > 2 and sys.argv[2] == "soft"

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="text/html", extra=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra: self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def do_HEAD(self): self.do_GET()
    def do_GET(self):
        host = self.headers.get("Host", "")
        p = self.path
        if host.startswith("dev."):
            return self.send(200, "<title>dev portal</title> internal build flag{vhost_found}")
        if SOFT:
            if p == "/real": return self.send(200, "<title>Real</title> real page flag{soft404_beaten}")
            return self.send(200, "<html><title>Home</title>Welcome to our site! Nothing here.</html>")
        if p == "/": return self.send(200, "<html><title>Corp</title><!-- devs: remember to remove /admin --><p>hello</p></html>")
        if p == "/robots.txt": return self.send(200, "User-agent: *\nDisallow: /admin\n", "text/plain")
        if p == "/admin": return self.send(301, "", extra=[("Location", "/admin/")])
        if p == "/admin/": return self.send(403, "<title>403 Forbidden</title>forbidden")
        if p == "/admin/config.php": return self.send(200, "<?php // db_pass = 'ZmxhZ3tidXN0ZWRfaXR9' ?>", "text/plain")
        if p == "/backup.zip": return self.send(200, ZIP, "application/zip")
        if p == "/.git/HEAD": return self.send(200, "ref: refs/heads/main\n", "text/plain")
        if p.startswith("/page.php?file="):
            f = p.split("=", 1)[1]
            if f == "secret": return self.send(200, "contents: flag{fuzz_hit}")
            return self.send(200, "no such file")
        if p == "/api": return self.send(200, '{"ok":true}', "application/json", [("X-Debug-Token", "ZmxhZ3toZWFkZXJfZmxhZ30=")])
        self.send(404, "<h1>Not Found</h1>")
class S(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
S(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
