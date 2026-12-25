# A real systemd machine (PID 1 = systemd) to test the service: install, sandbox, alerts, footprint.
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv openssh-server python3 iproute2 >/dev/null && \
    apt-get clean && rm -rf /var/lib/apt/lists/*
# a tiny local webhook receiver that logs each alert with the time it arrived
RUN printf '%s\n' \
 'import http.server, time' \
 'class H(http.server.BaseHTTPRequestHandler):' \
 '    def do_POST(self):' \
 '        b = self.rfile.read(int(self.headers.get("Content-Length", 0)))' \
 '        open("/root/hooks.log", "a").write("%.3f %s\n" % (time.time(), b.decode()))' \
 '        self.send_response(204); self.end_headers()' \
 '    def log_message(self, *a): pass' \
 'http.server.HTTPServer(("127.0.0.1", 9999), H).serve_forever()' > /root/hook.py && \
 printf '[Service]\nExecStart=/usr/bin/python3 /root/hook.py\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/hook.service && \
 systemctl enable hook.service ssh.service >/dev/null 2>&1 && systemctl mask systemd-binfmt.service proc-sys-fs-binfmt_misc.mount proc-sys-fs-binfmt_misc.automount >/dev/null 2>&1  # privileged: must not touch the shared kernel binfmt table
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
