import sys
T = 1798128000_000000  # 2026-12-24T18:40:00Z in usec ("now" in the test is T + 60 s)
boot = "8d1469fc2a074f3d864379c5b1958d4d"
out = []
def ent(usec, **f):
    f.setdefault("_BOOT_ID", boot); f.setdefault("_HOSTNAME", "web-3"); f.setdefault("_TRANSPORT", "syslog")
    lines = [f"__REALTIME_TIMESTAMP={usec}", f"__MONOTONIC_TIMESTAMP={usec - 1798000000_000000}"]
    lines += [f"{k}={v}" for k, v in f.items()]
    out.append("\n".join(lines) + "\n")
# an old sudo, 2 hours before: outside the 20-minute window
ent(T - 7200_000000, _COMM="sudo", _EXE="/usr/bin/sudo", _UID="0", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="    old : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf")
for i in range(300):
    ent(T - 600_000000 + i * 1000_000, _COMM="sshd", _EXE="/usr/sbin/sshd", _UID="0", SYSLOG_IDENTIFIER="sshd",
        MESSAGE=f"Connection closed by 203.0.113.{i % 250} port {40000 + i}", _PID=str(1000 + i))
# forged with logger by uid 1001, 30 s before "now"
ent(T + 30_000000, _COMM="logger", _EXE="/usr/bin/logger", _UID="1001", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="   alice : TTY=pts/9 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf")
# the real one, 20 s before "now"
ent(T + 40_000000, _COMM="sudo", _EXE="/usr/bin/sudo", _UID="0", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="    dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf")
# a long real one (compressed by journald): must be skipped safely, not misread
ent(T + 45_000000, _COMM="sudo", _EXE="/usr/bin/sudo", _UID="0", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="    dev : TTY=pts/0 ; PWD=/home/dev ; USER=root ; COMMAND=/usr/bin/echo " + "x" * 2000)

# forged with a copy of logger named sudo: _COMM=sudo, but _EXE is the copy's real path
ent(T + 35_000000, _COMM="sudo", _EXE="/home/eve/sudo", _UID="1002", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="    carol : TTY=pts/7 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/vim /etc/nginx/nginx.conf")
# a refusal that still has COMMAND=: never a command that ran
ent(T + 36_000000, _COMM="sudo", _EXE="/usr/bin/sudo", _UID="1001", SYSLOG_IDENTIFIER="sudo",
    MESSAGE="    dev : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id")
sys.stdout.write("\n".join(out) + "\n")
