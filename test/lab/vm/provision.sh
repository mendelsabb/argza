#!/bin/bash
# Provision a lab server (run as root inside the VM): Docker + compose stack, a Python app as app.service,
# a webhook receiver, and argza installed the way the menu does it (not --deep).
# Usage: provision.sh <argza-binary> [hooklog]
set -euo pipefail
BIN=${1:?binary}; HOOKLOG=${2:-/run/gwlab/hooks.log}
L=/opt/gwlab
export DEBIAN_FRONTEND=noninteractive
step() { echo "== $(date +%T) $*"; }

step "packages"
apt-get update -qq
apt-get install -y -qq docker.io docker-compose-v2 python3 logrotate cron openssh-server >/dev/null
systemctl enable --now docker cron >/dev/null 2>&1

step "app.service (python app on 127.0.0.1:8080)"
id appuser >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin appuser
install -d -m 755 /opt/app && install -m 755 $L/app/app.py $L/app/worker.py /opt/app/
install -d -o appuser -g appuser -m 755 /var/log/app
cat > /etc/systemd/system/app.service <<'U'
[Unit]
Description=Lab Python app
After=network.target
[Service]
User=appuser
Environment=PORT=8080 BIND=127.0.0.1 LOGFILE=/var/log/app/app.log
ExecStart=/usr/bin/python3 /opt/app/app.py
Restart=on-failure
RestartSec=1
[Install]
WantedBy=multi-user.target
U
cat > /etc/logrotate.d/app <<'U'
/var/log/app/*.log {
  daily
  rotate 3
  missingok
  notifempty
  compress
  delaycompress
}
U
systemctl daemon-reload && systemctl enable --now app >/dev/null 2>&1

step "compose stack in /opt/stack (postgres 16, redis 7, api, worker)"
install -d /opt/stack/api && cp $L/stack/compose.yaml /opt/stack/ && cp $L/app/Dockerfile $L/app/app.py $L/app/worker.py /opt/stack/api/
docker pull -q postgres:16 >/dev/null; docker pull -q redis:7 >/dev/null; docker pull -q python:3.12-slim >/dev/null
(cd /opt/stack && docker compose up -d --build --quiet-pull >/dev/null 2>&1)
docker compose -f /opt/stack/compose.yaml ps --format '{{.Service}} {{.State}}'

step "lab network addresses (private 10.77.0.5/.6 and a public-looking 203.0.113.5 on a dummy link)"
ip link show gwdummy >/dev/null 2>&1 || ip link add gwdummy type dummy
ip link set gwdummy up
for a in 10.77.0.5/32 10.77.0.6/32 203.0.113.5/32; do ip addr add $a dev gwdummy 2>/dev/null || true; done

step "labuser with an SSH key (login tests)"
id labuser >/dev/null 2>&1 || useradd -m -s /bin/bash labuser
install -d -o labuser -g labuser -m 700 /home/labuser/.ssh
[ -f /root/.ssh/gwlab ] || { install -d -m 700 /root/.ssh; ssh-keygen -q -N "" -t ed25519 -f /root/.ssh/gwlab -C gwlab; }
cp /root/.ssh/gwlab.pub /home/labuser/.ssh/authorized_keys; chown labuser:labuser /home/labuser/.ssh/authorized_keys; chmod 600 /home/labuser/.ssh/authorized_keys

step "webhook receiver (gwlab-hook.service -> $HOOKLOG)"
mkdir -p "$(dirname "$HOOKLOG")"
cat > /etc/systemd/system/gwlab-hook.service <<U
[Unit]
Description=argza lab webhook receiver
[Service]
Environment=HOOKLOG=$HOOKLOG
ExecStartPre=/bin/mkdir -p $(dirname "$HOOKLOG")
ExecStart=/usr/bin/python3 $L/vm/hook.py
Restart=always
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload && systemctl enable --now gwlab-hook >/dev/null 2>&1

step "argza, installed like the menu does (not --deep)"
install -m 755 "$BIN" /usr/local/bin/argza
argza install
printf 'webhook http://127.0.0.1:9999/hook\nmin_severity low\n' > /etc/argza/alerts.conf
chmod 600 /etc/argza/alerts.conf
# what `argza setup` would write for this server (format from internal/profile/profile.go)
cat > /etc/argza/profile.conf <<'P'
# What you told argza about this server (argza setup). Edit freely; argza re-reads it.
role = docker,database
cloud_firewall = no
backups = unknown
wake_me = always
quiet_hours = 23:00-07:00
daily_digest = 09:00
# services that must always run: argza alerts at once if one stops
services = app, docker
# login_alerts = new (first login from an address) | all | off
login_alerts = new
# ignore = <CHECK-ID> <reason>   (one per line; the finding stays visible as 'ignored')
P
systemctl enable --now argza
sleep 20
systemctl is-active argza
journalctl -u argza -o cat --no-pager | tail -5
step "done"
