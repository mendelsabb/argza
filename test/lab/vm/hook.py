# Lab webhook receiver: appends "<unix time> <POST body>" per request to $HOOKLOG (default /run/gwlab/hooks.log).
import http.server, os, time
LOG = os.environ.get("HOOKLOG", "/run/gwlab/hooks.log")
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        with open(LOG, "a") as f: f.write("%.3f %s\n" % (time.time(), b.decode(errors="replace").replace("\n", "\\n")))
        self.send_response(204); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 9999), H).serve_forever()
