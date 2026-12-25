#!/usr/bin/env python3
# One-off writer for the hand-written scenario files (test/lab/scenarios/*.sh). Each dict is one scenario.
import os, shlex, sys
D = sys.argv[1]
S = []
def sc(**k): S.append(k)

FF = "force_full"
# ---------------- canaries (prove the scorer can fail; excluded from totals) ----------------
sc(NAME="Z-canary-missed", FAMILY="Z", CANARY="1", SETUP="true", EXPECT="new NET-0001 subject=^1$ within 5",
   NOTE="deliberately wrong expectation: must score MISSED")
sc(NAME="Z-canary-noise", FAMILY="Z", CANARY="1", SETUP="listen 3306 0.0.0.0", EXPECT="none 15", CLEANUP="unlisten",
   EXPECT_OFF="allow resolved NET-0001\nnone 10", NOTE="an exposed MySQL port with 'expect nothing': must score NOISE")

# ---------------- A extras: the app as a systemd unit ----------------
sc(NAME="A-app-bind-all-on-5432", FAMILY="A", SETUP='app_dropin "Environment=PORT=5432 BIND=0.0.0.0"',
   EXPECT="new NET-0001 subject=^5432$ sev=critical within 10", CLEANUP="app_reset",
   EXPECT_OFF="resolved NET-0001 subject=^5432$ within 15", FIXCHECK="auto python3",
   NOTE="a deploy moves the app to 0.0.0.0:5432 (a database port); the restart itself must not alert")
sc(NAME="A-app-bind-all-on-8080", FAMILY="A", SETUP='app_dropin "Environment=BIND=0.0.0.0"', EXPECT="none 20",
   CLEANUP="app_reset", EXPECT_OFF="none 10", NOTE="app on 0.0.0.0:8080 (a web port): nothing to say")
sc(NAME="A-app-restart-routine", FAMILY="A", SETUP="systemctl restart app; sleep 2; systemctl restart app; sleep 2; systemctl restart app",
   EXPECT="none 20", NOTE="three routine restarts of a must-run service")
sc(NAME="A-app-deploy-new-env", FAMILY="A", SETUP='app_dropin "Environment=GWL_VERSION=2"', EXPECT="none 20",
   CLEANUP="app_reset", EXPECT_OFF="none 10", NOTE="a deploy: new env, daemon-reload, restart")
sc(NAME="A-app-cpu-spin-one-core", FAMILY="A", SETUP="curl -s -m 3 'http://127.0.0.1:8080/spin=4' >/dev/null",
   EXPECT="none 60", CLEANUP="app_reset", EXPECT_OFF="none 10",
   NOTE="Python threads share one core (GIL): one of 4 cores busy is not 'choking'")
sc(NAME="A-app-log-fills-disk", FAMILY="A", PRE="fill_to / 79", SETUP="curl -s -m 120 'http://127.0.0.1:8080/logmb=700' >/dev/null",
   EXPECT="new DISK-0001 subject=^/$ sev=medium within 15", FIXCHECK="auto /var|app",
   CLEANUP="truncate -s 0 /var/log/app/app.log; unfill /", EXPECT_OFF="resolved DISK-0001 subject=^/$ within 15",
   NOTE="disk at 79%, then the app writes 700 MB of real log lines")
sc(NAME="A-app-deleted-log-held-open", FAMILY="A", TIER="full",
   SETUP="curl -s -m 120 'http://127.0.0.1:8080/logmb=400' >/dev/null; rm -f /var/log/app/app.log",
   EXPECT="new DISK-0004 within fullscan", PROBE="watcher_has DISK-0004; scan_has DISK-0004", FIXCHECK="auto",
   CLEANUP="systemctl restart app; " + FF, EXPECT_OFF="allow resolved DISK-0004\nnone 15",
   NOTE="logrotate-style delete without a restart: 400 MB still held by app.service (owned by appuser)")

# ---------------- B: the same app as a bare nohup process ----------------
NOH = "lab_ssh '' 0 'cd /home/labuser; %s nohup %s /opt/app/app.py </dev/null >/dev/null 2>&1 &'"
sc(NAME="B-nohup-app-login-session", FAMILY="B", TIER="full", SETUP=NOH % ("PORT=8090", "python3"),
   EXPECT="new SVC-0002 within fullscan", CLEANUP="pkill -u labuser -f app.py; " + FF,
   EXPECT_OFF="resolved SVC-0002 within 20", NOTE="started over SSH with nohup: lives in a login session scope")
sc(NAME="B-nohup-app-risky-port", FAMILY="B", SETUP=NOH % ("PORT=6379 BIND=0.0.0.0", "python3"),
   EXPECT="new NET-0001 subject=^6379$ sev=critical within 10\nallow new SVC-0002", FIXCHECK="auto python3",
   CLEANUP="pkill -u labuser -f app.py; " + FF, EXPECT_OFF="resolved NET-0001 subject=^6379$ within 15\nallow resolved SVC-0002")
sc(NAME="B-nohup-app-from-tmp", FAMILY="B", SETUP="cp /usr/bin/python3 /tmp/gwl-py && chmod 755 /tmp/gwl-py && " + NOH % ("PORT=8092", "/tmp/gwl-py"),
   EXPECT="new IOC-0001 sev=high within 30\nallow new SVC-0002", CLEANUP="pkill -u labuser -f app.py; rm -f /tmp/gwl-py; " + FF,
   EXPECT_OFF="resolved IOC-0001 within 45\nallow resolved SVC-0002", NOTE="an interpreter copied to /tmp and run from there")
sc(NAME="B-nohup-app-dies", FAMILY="B", KIND="want", PRE=NOH % ("PORT=8093", "python3"),
   SETUP="pkill -9 -u labuser -f app.py", EXPECT="new * within 30\nallow resolved SVC-0002",
   CLEANUP=FF, EXPECT_OFF="allow resolved SVC-0002\nnone 10", NOTE="the only copy of the app, started by hand, is killed")

# ---------------- C: Docker ----------------
sc(NAME="C-container-exits-nonzero", FAMILY="C", KIND="want",
   SETUP="docker run -d --name gwl-c python:3.12-slim sh -c 'sleep 3; exit 1' >/dev/null", EXPECT="new * within 30",
   CLEANUP="dk_rm", EXPECT_OFF="none 10", NOTE="a container (restart: no) dies with exit code 1")
sc(NAME="C-container-restart-always-loop", FAMILY="C", KIND="want",
   SETUP="docker run -d --name gwl-c --restart always python:3.12-slim sh -c 'sleep 1; exit 1' >/dev/null",
   EXPECT="new * within 60\nmax 3 *\nnone 60", CLEANUP="dk_rm", EXPECT_OFF="allow resolved *\nnone 10",
   NOTE="restart: always crash loop")
sc(NAME="C-container-oom-killed", FAMILY="C",
   SETUP="docker run -d --name gwl-c --memory 64m --memory-swap 64m python:3.12-slim python3 -c 'x=[]\nwhile True: x.append(bytearray(8<<20))' >/dev/null",
   EXPECT="new|again MEM-0001 within 20", FIXCHECK="auto", CLEANUP="dk_rm", EXPECT_OFF="none 10",
   NOTE="mem_limit 64m container is OOM-killed")
BUILD = ("mkdir -p /opt/gwlbuild && printf 'FROM python:3.12-slim\\nRUN apt-get update && apt-get install -y --no-install-recommends curl procps && rm -rf /var/lib/apt/lists/*\\n' > /opt/gwlbuild/Dockerfile\n"
         "(docker build -q --no-cache -t gwlbuild /opt/gwlbuild >/dev/null 2>&1 &)\n"
         "sleep 12; { echo \"apt running inside the build: $(pgrep -a 'apt-get|apt|dpkg' | head -3 | tr '\\n' ';')\"; scan_has DISK-0003; } > /var/lib/gwlab/probe-build.txt\n"
         "wait_for '! pgrep -f \"docker build\"' 300")
sc(NAME="C-docker-build-with-apt", FAMILY="C", SETUP=BUILD, EXPECT="none 45", PROBE="cat /var/lib/gwlab/probe-build.txt",
   CLEANUP="docker rmi -f gwlbuild >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1; rm -rf /opt/gwlbuild", EXPECT_OFF="none 10",
   NOTE="docker build that runs apt-get: disk burst, apt visible in /proc from the host")
sc(NAME="C-docker-pull-big-image", FAMILY="C", SETUP="docker pull -q python:3.12 >/dev/null", EXPECT="none 45",
   CLEANUP="docker rmi python:3.12 >/dev/null 2>&1", EXPECT_OFF="none 15", NOTE="~1 GB image pulled")
sc(NAME="C-apt-inside-container", FAMILY="C",
   SETUP=("docker run -d --name gwl-apt python:3.12-slim sleep 600 >/dev/null\n(docker exec gwl-apt sh -c 'apt-get update -qq && apt-get install -y -qq vim >/dev/null' &)\n"
          "sleep 8; { echo \"apt in container: $(pgrep -a 'apt-get|dpkg|http' | head -3 | tr '\\n' ';')\"; scan_has DISK-0003; } > /var/lib/gwlab/probe-apt.txt\n"
          "wait_for '! pgrep -f \"apt-get install\"' 240"),
   EXPECT="none 30", PROBE="cat /var/lib/gwlab/probe-apt.txt", CLEANUP="dk_rm", EXPECT_OFF="none 10",
   NOTE="apt-get install inside a running container")
DOCKTCP = ("mkdir -p /etc/systemd/system/docker.service.d && printf '[Service]\\nExecStart=\\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://%s:2375 --containerd=/run/containerd/containerd.sock\\n' > /etc/systemd/system/docker.service.d/gwl.conf\n"
           "systemctl daemon-reload && systemctl restart docker")
DOCKBACK = "rm -f /etc/systemd/system/docker.service.d/gwl.conf; systemctl daemon-reload; systemctl restart docker; stack_ok"
sc(NAME="C-docker-api-tcp-all", FAMILY="C", SETUP=DOCKTCP % "0.0.0.0", EXPECT="new NET-0002 subject=^2375$ sev=critical within 20",
   CLEANUP=DOCKBACK, EXPECT_OFF="resolved NET-0002 subject=^2375$ within 20", FIXCHECK="",
   NOTE="dockerd -H tcp://0.0.0.0:2375 via a systemd drop-in (docker restarts: that restart must not alert)")
sc(NAME="C-docker-api-tcp-loopback", FAMILY="C", SETUP=DOCKTCP % "127.0.0.1", EXPECT="none 20", CLEANUP=DOCKBACK, EXPECT_OFF="none 15")
sc(NAME="C-docker-hostnet-redis", FAMILY="C", SETUP="docker run -d --name gwl-c --network host redis:7 >/dev/null",
   EXPECT="new NET-0001 subject=^6379$ sev=critical within 15\nallow new NET-0004", CLEANUP="dk_rm",
   EXPECT_OFF="resolved NET-0001 subject=^6379$ within 15\nallow resolved NET-0004", NOTE="redis:7 with --network host")
sc(NAME="C-docker-log-limits-fixed", FAMILY="C",
   SETUP="printf '{\"log-opts\": {\"max-size\": \"10m\", \"max-file\": \"3\"}}\\n' > /etc/docker/daemon.json && systemctl restart docker",
   EXPECT="resolved DOCK-0001 within 20", CLEANUP="rm -f /etc/docker/daemon.json; systemctl restart docker; stack_ok",
   EXPECT_OFF="new DOCK-0001 within 20", NOTE="the owner follows DOCK-0001's advice; then undoes it")
sc(NAME="C-container-log-growth-prediction", FAMILY="C",
   SETUP=("docker run -d --name gwl-log python:3.12-slim python3 -c \"import sys,time\nl='x'*1000\nwhile True:\n for i in range(1000): print(l)\n sys.stdout.flush(); time.sleep(1)\" >/dev/null"),
   EXPECT="new DISK-0003 subject=^/$ within 480", FIXCHECK="auto",
   CLEANUP="dk_rm", EXPECT_OFF="resolved DISK-0003 subject=^/$ within 420\ntail 10",
   NOTE="a chatty container writes ~60 MB/min of json-file logs for minutes (prediction needs 5 min of history)")

# ---------------- D: the compose stack ----------------
OVR = "printf '%s' > /opt/stack/compose.override.yaml && cd /opt/stack && docker compose up -d >/dev/null 2>&1"
UNOVR = "rm -f /opt/stack/compose.override.yaml; cd /opt/stack && docker compose up -d --remove-orphans >/dev/null 2>&1; stack_ok"
sc(NAME="D-stack-db-stopped", FAMILY="D", KIND="want", SETUP="stack stop db >/dev/null 2>&1", EXPECT="new * within 30",
   CLEANUP="stack_ok", EXPECT_OFF="allow resolved *\nnone 10", NOTE="Postgres container stopped")
sc(NAME="D-stack-redis-stopped", FAMILY="D", KIND="want", SETUP="stack stop redis >/dev/null 2>&1", EXPECT="new * within 30",
   CLEANUP="stack_ok", EXPECT_OFF="allow resolved *\nnone 10")
sc(NAME="D-stack-api-loops-db-down", FAMILY="D", KIND="want", SETUP="stack stop db >/dev/null 2>&1; stack restart api >/dev/null 2>&1",
   EXPECT="new * within 60\nmax 3 *\nnone 45", CLEANUP="stack_ok; stack restart api >/dev/null 2>&1", EXPECT_OFF="allow resolved *\nnone 10",
   NOTE="api needs the db at start: it exits 2 and restart: unless-stopped loops it")
sc(NAME="D-stack-worker-crashloop", FAMILY="D", KIND="want",
   SETUP=OVR % "services:\\n  worker:\\n    environment: { EXIT_AFTER: \"1\", EVERY: \"1\" }\\n",
   EXPECT="new * within 60\nmax 3 *\nnone 45", CLEANUP=UNOVR, EXPECT_OFF="allow resolved *\nnone 10")
sc(NAME="D-stack-deploy-build", FAMILY="D",
   SETUP="echo \"# deploy $(date +%s)\" >> /opt/stack/api/app.py && cd /opt/stack && docker compose up -d --build >/dev/null 2>&1",
   EXPECT="none 60", NOTE="routine deploy: rebuild api image, recreate api and worker")
sc(NAME="D-stack-down-up", FAMILY="D", SETUP="cd /opt/stack && docker compose down >/dev/null 2>&1 && docker compose up -d >/dev/null 2>&1",
   EXPECT="none 60", CLEANUP="stack_ok")
sc(NAME="D-stack-db-port-published", FAMILY="D", SETUP=OVR % "services:\\n  db:\\n    ports: [\"5432:5432\"]\\n",
   EXPECT="new NET-0001 subject=^5432$ sev=critical within 30\nallow new NET-0004|NET-0005", FIXCHECK="auto docker-proxy",
   CLEANUP=UNOVR, EXPECT_OFF="resolved NET-0001 subject=^5432$ within 20\nallow resolved NET-0004|NET-0005",
   NOTE="someone adds ports: 5432:5432 to debug from a laptop")
sc(NAME="D-stack-redis-port-loopback", FAMILY="D", SETUP=OVR % "services:\\n  redis:\\n    ports: [\"127.0.0.1:6379:6379\"]\\n",
   EXPECT="none 30", CLEANUP=UNOVR, EXPECT_OFF="none 10")
sc(NAME="D-stack-volume-fills-disk", FAMILY="D",
   SETUP="fill_to / 83 $(docker volume inspect -f '{{.Mountpoint}}' stack_dbdata)/gwl-fill.bin",
   EXPECT="new DISK-0001 subject=^/$ sev=medium within 10", FIXCHECK="auto",
   CLEANUP="rm -f $(docker volume inspect -f '{{.Mountpoint}}' stack_dbdata)/gwl-fill.bin",
   EXPECT_OFF="resolved DISK-0001 subject=^/$ within 15", NOTE="the Postgres volume grows until / is 83% full")
sc(NAME="D-stack-pull-noop", FAMILY="D", SETUP="stack pull -q >/dev/null 2>&1", EXPECT="none 30")

# ---------------- E: configuration-management changes (shell "playbooks" run as root, not Ansible) ----------------
SSHD = "printf '%s\\n' > /etc/ssh/sshd_config.d/%s && systemctl reload ssh"
sc(NAME="E-ssh-passwords-on", FAMILY="E", SETUP=SSHD % ("PasswordAuthentication yes", "05-gwl.conf"),
   EXPECT="new SSH-0001 within 10", FIXCHECK="auto", AFTERFIX="sshd -T | grep -i '^passwordauthentication'; echo '(what the running sshd uses after running the Fix line from the alert)'",
   CLEANUP="rm -f /etc/ssh/sshd_config.d/05-gwl.conf /etc/ssh/sshd_config.d/00-hardening.conf; systemctl reload ssh",
   EXPECT_OFF="resolved SSH-0001 within 10\nnone 10", NOTE="a drop-in that sorts before 60-cloudimg-settings.conf (first value wins)")
sc(NAME="E-ssh-passwords-on-but-overridden", FAMILY="E", SETUP=SSHD % ("PasswordAuthentication yes", "zz-gwl.conf"),
   EXPECT="none 15", CLEANUP="rm -f /etc/ssh/sshd_config.d/zz-gwl.conf; systemctl reload ssh", EXPECT_OFF="none 10",
   NOTE="sshd uses the first value: 60-cloudimg-settings.conf already says no, so passwords stay off (check: sshd -T)")
sc(NAME="E-ssh-root-login-yes", FAMILY="E", SETUP=SSHD % ("PermitRootLogin yes", "05-gwl.conf"), EXPECT="new SSH-0002 within 10",
   CLEANUP="rm -f /etc/ssh/sshd_config.d/05-gwl.conf; systemctl reload ssh", EXPECT_OFF="resolved SSH-0002 within 10",
   NOTE="root login allowed (passwords are still off for everyone)")
sc(NAME="E-ssh-root-and-passwords", FAMILY="E", SETUP=SSHD % ("PasswordAuthentication yes\\nPermitRootLogin yes", "05-gwl.conf"),
   EXPECT="new SSH-0001 within 10\nnew SSH-0002 within 10", CLEANUP="rm -f /etc/ssh/sshd_config.d/05-gwl.conf; systemctl reload ssh",
   EXPECT_OFF="resolved SSH-0001 within 10\nresolved SSH-0002 within 10")
sc(NAME="E-useradd-one", FAMILY="E", SETUP="useradd -m -s /bin/bash gwluser1", EXPECT="new USR-0003 subject=^gwluser1$ within 10",
   CLEANUP="userdel -rf gwluser1 2>/dev/null", EXPECT_OFF="none 15")
sc(NAME="E-useradd-five-at-once", FAMILY="E", SETUP="for i in 1 2 3 4 5; do useradd -m -s /bin/bash gwlteam$i; done",
   EXPECT="\n".join("new USR-0003 subject=^gwlteam%d$ within 15" % i for i in range(1, 6)) + "\nmax 5 *",
   CLEANUP="for i in 1 2 3 4 5; do userdel -rf gwlteam$i 2>/dev/null; done", EXPECT_OFF="none 15")
sc(NAME="E-useradd-system-account", FAMILY="E", SETUP="useradd --system --no-create-home --shell /usr/sbin/nologin gwlsvc",
   EXPECT="none 15", CLEANUP="userdel gwlsvc", EXPECT_OFF="none 10", NOTE="a package-style system account (no shell)")
sc(NAME="E-uid0-account", FAMILY="E", SETUP="echo 'gwlroot:x:0:0::/root:/bin/bash' >> /etc/passwd",
   EXPECT="new USR-0001 sev=critical within 10\nallow new USR-0003", CLEANUP="sed -i '/^gwlroot:/d' /etc/passwd",
   EXPECT_OFF="resolved USR-0001 within 10")
sc(NAME="E-sudoers-nopasswd", FAMILY="E",
   SETUP="echo 'labuser ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/gwl-labuser && chmod 440 /etc/sudoers.d/gwl-labuser",
   EXPECT="new USR-0002 within 15", PROBE="watcher_has USR-0002; scan_has USR-0002", CLEANUP="rm -f /etc/sudoers.d/gwl-labuser",
   EXPECT_OFF="allow resolved USR-0002\nnone 10")
sc(NAME="E-docker-group-add", FAMILY="E", SETUP="usermod -aG docker labuser", EXPECT="new DOCK-0002 within 10",
   CLEANUP="gpasswd -d labuser docker >/dev/null", EXPECT_OFF="resolved DOCK-0002 within 10")
sc(NAME="E-resolv-broken-symlink", FAMILY="E", SETUP="ln -sfn /run/gwl-nowhere/resolv.conf /etc/resolv.conf",
   EXPECT="new DNS-0001 within 10", FIXCHECK="auto resolv", CLEANUP="ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
   EXPECT_OFF="resolved DNS-0001 within 10")
sc(NAME="E-resolv-static-valid", FAMILY="E", SETUP="rm -f /etc/resolv.conf && printf 'nameserver 1.1.1.1\\n' > /etc/resolv.conf",
   EXPECT="none 15", CLEANUP="ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf", EXPECT_OFF="none 10")
sc(NAME="E-resolv-no-nameserver", FAMILY="E", SETUP="rm -f /etc/resolv.conf && printf '# managed by config tool\\n' > /etc/resolv.conf",
   EXPECT="new DNS-0001 within 10", CLEANUP="ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
   EXPECT_OFF="resolved DNS-0001 within 10")
sc(NAME="E-apt-install-rpcbind", FAMILY="E", SETUP="apt-get install -y -qq rpcbind >/dev/null 2>&1",
   EXPECT="new NET-0001 subject=^111$ sev=high within 30", FIXCHECK="auto",
   CLEANUP="apt-get purge -y -qq rpcbind >/dev/null 2>&1", EXPECT_OFF="resolved NET-0001 subject=^111$ within 30\nallow resolved *\nallow new UPD-0002")
sc(NAME="E-apt-install-nginx", FAMILY="E", SETUP="apt-get install -y -qq nginx >/dev/null 2>&1", EXPECT="none 45",
   CLEANUP="apt-get purge -y -qq nginx nginx-common >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1", EXPECT_OFF="none 30")
sc(NAME="E-apt-install-redis-server", FAMILY="E", SETUP="apt-get install -y -qq redis-server >/dev/null 2>&1", EXPECT="none 45",
   CLEANUP="apt-get purge -y -qq redis-server redis-tools >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1", EXPECT_OFF="none 30",
   NOTE="Ubuntu's redis-server listens on 127.0.0.1 by default")
sc(NAME="E-unattended-upgrades-off", FAMILY="E", SETUP="printf 'APT::Periodic::Unattended-Upgrade \"0\";\\n' > /etc/apt/apt.conf.d/99gwl-off",
   EXPECT="new UPD-0001 sev=high within 15", CLEANUP="rm -f /etc/apt/apt.conf.d/99gwl-off", EXPECT_OFF="resolved UPD-0001 within 15")
sc(NAME="E-unattended-upgrades-removed", FAMILY="E", SETUP="apt-get remove -y -qq unattended-upgrades >/dev/null 2>&1",
   EXPECT="new UPD-0001 sev=high within fullscan", FIXCHECK="", CLEANUP="apt-get install -y -qq unattended-upgrades >/dev/null 2>&1",
   EXPECT_OFF="resolved UPD-0001 within fullscan")
sc(NAME="E-disable-cron", FAMILY="E", SETUP="systemctl disable --now cron >/dev/null 2>&1", EXPECT="none 20",
   CLEANUP="systemctl enable --now cron >/dev/null 2>&1", EXPECT_OFF="none 10", NOTE="cron is not in the must-run list")
sc(NAME="E-mustrun-docker-stopped", FAMILY="E", SETUP="systemctl stop docker.socket docker",
   EXPECT="new SVC-0001 subject=^docker.service$ sev=critical within 10", FIXCHECK="auto docker",
   CLEANUP="systemctl start docker; stack_ok", EXPECT_OFF="resolved SVC-0001 subject=^docker.service$ within 15")
sc(NAME="E-write-50-files-unwatched-etc", FAMILY="E", SETUP="mkdir -p /etc/gwlconf && for i in $(seq 1 50); do echo \"k=$i\" > /etc/gwlconf/app$i.conf; done",
   EXPECT="none 20", CLEANUP="rm -rf /etc/gwlconf", EXPECT_OFF="none 10")
sc(NAME="E-write-50-cron-files", FAMILY="E", SETUP="for i in $(seq 1 50); do echo \"0 4 * * * root /bin/true $i\" > /etc/cron.d/gwl-$i; done",
   EXPECT="none 30", CLEANUP="rm -f /etc/cron.d/gwl-*", EXPECT_OFF="none 15")
sc(NAME="E-write-50-unit-files", FAMILY="E",
   SETUP="for i in $(seq 1 50); do printf '[Service]\\nExecStart=/bin/true\\n' > /etc/systemd/system/gwl-u$i.service; done; systemctl daemon-reload",
   EXPECT="none 30", CLEANUP="rm -f /etc/systemd/system/gwl-u*.service; systemctl daemon-reload", EXPECT_OFF="none 15")
sc(NAME="E-playbook-webserver", FAMILY="E",
   SETUP=("useradd -m -s /bin/bash gwldeploy && usermod -aG docker gwldeploy\n"
          "apt-get install -y -qq nginx >/dev/null 2>&1 && printf 'server { listen 8088; }\\n' > /etc/nginx/conf.d/gwl.conf && systemctl reload nginx\n"
          "echo '15 2 * * * root /usr/bin/find /var/www -name \"*.tmp\" -delete' > /etc/cron.d/gwl-cleanup\n"
          "mkdir -p /etc/gwlconf && for i in $(seq 1 20); do echo x > /etc/gwlconf/site$i; done"),
   EXPECT="new USR-0003 subject=^gwldeploy$ within 60\nnew DOCK-0002 within 60\nmax 3 *",
   CLEANUP="userdel -rf gwldeploy 2>/dev/null; apt-get purge -y -qq nginx nginx-common >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1; rm -rf /etc/cron.d/gwl-cleanup /etc/gwlconf /etc/nginx",
   EXPECT_OFF="resolved DOCK-0002 within 30\nnone 15", NOTE="one 'playbook' run: deploy user in docker group, nginx on 8088, a cron job, 20 config files")

# ---------------- F: security ----------------
sc(NAME="F-ld-so-preload", FAMILY="F", SETUP="echo /usr/lib/aarch64-linux-gnu/libc.so.6 > /etc/ld.so.preload",
   EXPECT="new IOC-0003 within 10", CLEANUP="rm -f /etc/ld.so.preload", EXPECT_OFF="resolved IOC-0003 within 10")
sc(NAME="F-unit-runs-from-tmp", FAMILY="F",
   SETUP="cp /bin/sleep /tmp/gwl-d && printf '[Service]\\nExecStart=/tmp/gwl-d 600\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/gwl-tmpd.service && systemctl daemon-reload && systemctl enable --now gwl-tmpd 2>/dev/null",
   EXPECT="new IOC-0003 within 15\nallow new IOC-0001", CLEANUP="systemctl disable --now gwl-tmpd 2>/dev/null; rm -f /etc/systemd/system/gwl-tmpd.service /tmp/gwl-d; systemctl daemon-reload",
   EXPECT_OFF="resolved IOC-0003 within 15\nallow resolved IOC-0001")
sc(NAME="F-unit-runs-from-hidden-dir", FAMILY="F",
   SETUP="mkdir -p /opt/.gwl && cp /bin/sleep /opt/.gwl/d && printf '[Service]\\nExecStart=/opt/.gwl/d 600\\n[Install]\\nWantedBy=multi-user.target\\n' > /etc/systemd/system/gwl-hid.service && systemctl daemon-reload && systemctl enable --now gwl-hid 2>/dev/null",
   EXPECT="new IOC-0003 within 15", CLEANUP="systemctl disable --now gwl-hid 2>/dev/null; rm -rf /etc/systemd/system/gwl-hid.service /opt/.gwl; systemctl daemon-reload",
   EXPECT_OFF="resolved IOC-0003 within 15")
sc(NAME="F-crontab-world-writable", FAMILY="F", SETUP="chmod 666 /etc/crontab", EXPECT="new FS-0003 within 10",
   CLEANUP="chmod 644 /etc/crontab", EXPECT_OFF="resolved FS-0003 within 10")
sc(NAME="F-login-new-address-local", FAMILY="F", PRE="forget_logins", SETUP="lab_ssh '' 1 'sleep 4' >/dev/null 2>&1",
   EXPECT="new AUTH-0001 subject=127.0.0.1 within 15", EXPECT_OFF="none 10", NOTE="interactive SSH (a tty) from 127.0.0.1, first time")
sc(NAME="F-login-same-address-again", FAMILY="F", PRE="forget_logins; lab_ssh '' 1 'sleep 4' >/dev/null 2>&1; sleep 4",
   SETUP="lab_ssh '' 1 'sleep 4' >/dev/null 2>&1", EXPECT="none 20")
sc(NAME="F-login-new-private-address", FAMILY="F", SETUP="TARGET=10.77.0.5 lab_ssh 10.77.0.5 1 'sleep 4' >/dev/null 2>&1",
   EXPECT="new AUTH-0001 subject=10.77.0.5 within 15", PRE="sed -i '/10.77.0.5/d' /var/lib/argza/known-logins")
sc(NAME="F-login-new-public-address", FAMILY="F", SETUP="TARGET=203.0.113.5 lab_ssh 203.0.113.5 1 'sleep 4' >/dev/null 2>&1",
   EXPECT="new AUTH-0001 subject=203.0.113.5 within 15", PRE="sed -i '/203.0.113.5/d' /var/lib/argza/known-logins")
sc(NAME="F-login-noninteractive-new-address", FAMILY="F", KIND="want",
   PRE="sed -i '/10.77.0.6/d' /var/lib/argza/known-logins",
   SETUP="TARGET=10.77.0.6 lab_ssh 10.77.0.6 0 'id; sleep 4' >/dev/null 2>&1",
   EXPECT="new AUTH-0001 subject=10.77.0.6 within 15", NOTE="ssh host command (no tty), the way Ansible and scripts log in")
sc(NAME="F-login-alerts-all", FAMILY="F",
   PRE="sed -i 's/^login_alerts = .*/login_alerts = all/' /etc/argza/profile.conf; lab_ssh '' 1 'sleep 3' >/dev/null 2>&1; sleep 5",
   SETUP="lab_ssh '' 1 'sleep 4' >/dev/null 2>&1", EXPECT="new AUTH-0001 subject=127.0.0.1 within 15",
   CLEANUP="sed -i 's/^login_alerts = .*/login_alerts = new/' /etc/argza/profile.conf", NOTE="login_alerts = all: every login")

# ---------------- G: operations ----------------
sc(NAME="G-inodes-85", FAMILY="G", PRE="loopfs ino 64 2048", SETUP="mkdir -p /srv/ino/f && cd /srv/ino/f && python3 -c \"\nimport os\ns=os.statvfs('.')\nn=int(s.f_files*0.86)-(s.f_files-s.f_ffree)\nfor i in range(n): open('f%d'%i,'w').close()\"",
   EXPECT="new DISK-0002 subject=^/srv/ino$ sev=medium within 10", FIXCHECK="auto /srv/ino", CLEANUP="unloopfs ino",
   EXPECT_OFF="resolved DISK-0002 subject=^/srv/ino$ within 15")
sc(NAME="G-inodes-100", FAMILY="G", PRE="loopfs ino 64 2048", SETUP="mkdir -p /srv/ino/f && cd /srv/ino/f && python3 -c \"\ni=0\nwhile True:\n  try: open('f%d'%i,'w').close(); i+=1\n  except OSError: break\nprint(i,'files, then: no space left')\"",
   EXPECT="new DISK-0002 subject=^/srv/ino$ sev=high within 10", CLEANUP="unloopfs ino", EXPECT_OFF="resolved DISK-0002 subject=^/srv/ino$ within 15")
sc(NAME="G-boot-too-small-for-kernel", FAMILY="G", TIER="full", SETUP="fill_to /boot 94",
   EXPECT="new DISK-0005 within fullscan\nnew DISK-0001 subject=^/boot$ within 10", PROBE="ls -la /boot | head; df -h /boot",
   CLEANUP="unfill /boot; " + FF, EXPECT_OFF="resolved DISK-0005 within 20\nresolved DISK-0001 subject=^/boot$ within 20",
   NOTE="/boot is a separate 891 MB partition on this image")
sc(NAME="G-reboot-required", FAMILY="G", TIER="full",
   SETUP="echo '*** System restart required ***' > /run/reboot-required && echo linux-image-6.8.0-999-generic > /run/reboot-required.pkgs",
   EXPECT="new UPD-0002 within fullscan", FIXCHECK="", CLEANUP="rm -f /run/reboot-required /run/reboot-required.pkgs; " + FF,
   EXPECT_OFF="resolved UPD-0002 within 20")
sc(NAME="H-swap-fix-as-advised", FAMILY="H", TIER="full",
   SETUP="argza scan --json | python3 -c \"import json,sys\nfor f in json.load(sys.stdin)['findings']:\n  if f['id']=='MEM-0002' and f.get('fix'): print('\\n'.join(f['fix']['commands']))\" > /var/lib/gwlab/swapfix.sh; cat /var/lib/gwlab/swapfix.sh; timeout 120 bash -e /var/lib/gwlab/swapfix.sh </dev/null",
   EXPECT="resolved MEM-0002 within fullscan", PROBE="swapon --show; grep swapfile /etc/fstab",
   CLEANUP="swapoff /swapfile; rm -f /swapfile; sed -i '\\#^/swapfile #d' /etc/fstab; " + FF, EXPECT_OFF="new MEM-0002 within 20",
   NOTE="runs the three commands MEM-0002 gives, exactly, non-interactively")
sc(NAME="G-clock-not-synced", FAMILY="G", TIER="full", SETUP="timedatectl set-ntp false; sleep 1; date -s '+2 seconds' >/dev/null",
   EXPECT="new TIME-0001 within fullscan", FIXCHECK="",
   CLEANUP="timedatectl set-ntp true; wait_for '[ \"$(timedatectl show -p NTPSynchronized --value)\" = yes ]' 90; " + FF,
   EXPECT_OFF="resolved TIME-0001 within 30", NOTE="NTP off and the clock stepped by hand (the kernel marks it unsynchronised)")
sc(NAME="G-data-disk-readonly", FAMILY="G", PRE="loopfs ro 64", SETUP="mount -o remount,ro /srv/ro",
   EXPECT="new SYS-0001 sev=critical within 10", CLEANUP="mount -o remount,rw /srv/ro; unloopfs ro", EXPECT_OFF="resolved SYS-0001 within 15")
sc(NAME="G-cpu-pressure", FAMILY="G", SETUP="spin 12", EXPECT="new PERF-0001 within 75", FIXCHECK="auto",
   CLEANUP="systemctl stop gwl-spin", EXPECT_OFF="resolved PERF-0001 within 150", NOTE="12 busy loops on 4 vCPUs")
sc(NAME="G-oom-global", FAMILY="G",
   SETUP="systemd-run -q --unit gwl-hog python3 -c 'x=[]\nwhile True: x.append(bytearray(64<<20))'; wait_for '! systemctl is-active -q gwl-hog' 60",
   EXPECT="new|again MEM-0001 within 15", CLEANUP="systemctl reset-failed gwl-hog 2>/dev/null; stack_ok", EXPECT_OFF="none 10",
   NOTE="a process eats all RAM (no swap, no limit) until the kernel OOM killer picks it")
sc(NAME="G-big-log-file", FAMILY="G", TIER="full", SETUP="fallocate -l 1200M /var/log/app/gwl-huge.log",
   EXPECT="new LOG-0001 within fullscan", CLEANUP="rm -f /var/log/app/gwl-huge.log; " + FF, EXPECT_OFF="resolved LOG-0001 within 20")
sc(NAME="G-nightly-backup-fails", FAMILY="G",
   SETUP="printf '[Unit]\\nDescription=Nightly backup\\n[Service]\\nType=oneshot\\nExecStart=/bin/sh -c \"echo pg_dump: connection refused >&2; exit 1\"\\n' > /etc/systemd/system/gwl-backup.service && systemctl daemon-reload && systemctl start gwl-backup 2>/dev/null; true",
   EXPECT="new SVC-0001 subject=^gwl-backup.service$ sev=high within 10", FIXCHECK="auto connection refused|gwl-backup",
   CLEANUP="systemctl reset-failed gwl-backup; rm -f /etc/systemd/system/gwl-backup.service; systemctl daemon-reload",
   EXPECT_OFF="resolved SVC-0001 subject=^gwl-backup.service$ within 15")
sc(NAME="G-disk-filling-steadily", FAMILY="G", PRE="loopfs grow 600",
   SETUP="systemd-run -q --unit gwl-grow bash -c 'i=0; while :; do head -c 10M /dev/urandom > /srv/grow/f$i; i=$((i+1)); sleep 30; done'",
   EXPECT="new DISK-0003 subject=^/srv/grow$ within 420", FIXCHECK="auto /srv/grow",
   CLEANUP="systemctl stop gwl-grow; unloopfs grow", EXPECT_OFF="resolved DISK-0003 subject=^/srv/grow$ within 20\nallow resolved *",
   NOTE="a 600 MB data disk grows 20 MB/min (about 25 minutes to full)")

for k in S:
    with open(os.path.join(D, k["NAME"] + ".sh"), "w") as f:
        f.write("# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)\n")
        for key in ("NAME", "FAMILY", "TIER", "KIND", "CANARY", "PRE", "SETUP", "EXPECT", "PROBE", "FIXCHECK", "AFTERFIX", "CLEANUP", "EXPECT_OFF", "NOTE"):
            if key in k:
                f.write("%s=%s\n" % (key, shlex.quote(k[key].strip())))
print(len(S), "scenarios written")
