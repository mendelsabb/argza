#!/usr/bin/env python3
"""Lab app: a tiny HTTP service with endpoints that misbehave on purpose.
Env: PORT (8080), BIND (127.0.0.1), LOGFILE (optional), CRASH_ON_START=1, DB_HOST/DB_PORT (exit at start if unreachable)."""
import http.server, os, socket, sys, threading, time
PORT = int(os.environ.get("PORT", "8080")); BIND = os.environ.get("BIND", "127.0.0.1")
LOG = os.environ.get("LOGFILE")
if os.environ.get("CRASH_ON_START") == "1":
    print("config error: CRASH_ON_START=1", file=sys.stderr); sys.exit(1)
if os.environ.get("DB_HOST"):
    try: socket.create_connection((os.environ["DB_HOST"], int(os.environ.get("DB_PORT", "5432"))), 3).close()
    except OSError as e: print("cannot reach database:", e, file=sys.stderr); sys.exit(2)
logf = open(LOG, "a", buffering=1) if LOG else None
hog = []
def log(msg):
    line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    if logf: logf.write(line + "\n")
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = self.path
        if p == "/crash": log("crash requested"); os._exit(1)
        if p == "/leak":
            threading.Thread(target=leak, daemon=True).start()
        if p.startswith("/spin"):
            n = int(p.split("=")[1]) if "=" in p else 1
            for _ in range(n): threading.Thread(target=spin, daemon=True).start()
        if p.startswith("/logmb="):
            mb = int(p.split("=")[1]); chunk = "x" * 1023 + "\n"
            for _ in range(mb * 1024): logf.write(chunk) if logf else None
        body = b"ok\n"; self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, fmt, *a): log("req " + (fmt % a))
def leak():
    while True: hog.append(bytearray(20 << 20)); time.sleep(0.05)
def spin():
    while True: pass
http.server.ThreadingHTTPServer.allow_reuse_address = True
log("listening on %s:%d" % (BIND, PORT))
http.server.ThreadingHTTPServer((BIND, PORT), H).serve_forever()
