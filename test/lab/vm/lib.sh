# Helpers for scenario SETUP / CLEANUP / FIXCHECK code. Sourced by the runner (root, inside the lab VM).
# Everything a scenario creates is named gwl* so reset_all can always find and remove it.
export DEBIAN_FRONTEND=noninteractive
STATE=/var/lib/argza
LOOPDIR=/var/lib/gwlab-loop

# listen PORT BIND [user]: a plain TCP listener as a transient systemd unit (like a real daemon would be)
listen() {
  local port=$1 bind=$2 u=gwl-l-$1-$(echo "$2" | tr -c 'a-z0-9\n' '-')
  systemd-run -q --unit "$u" --property=User=nobody python3 -c '
import socket, sys, time
a, p = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if ":" in a: s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0 if a == "::" else 1)
s.bind((a, p)); s.listen(16); time.sleep(10**7)' "$bind" "$port"
  for i in $(seq 1 100); do ss -ltn "sport = :$port" | grep -q LISTEN && return 0; sleep 0.1; done
  echo "listener $port $bind did not start" >&2; return 1
}
unlisten() { systemctl stop 'gwl-l-*' 2>/dev/null; systemctl reset-failed 'gwl-l-*' 2>/dev/null; true; }

# app.service variants: a drop-in, then a clean restart
app_dropin() {
  mkdir -p /etc/systemd/system/app.service.d
  printf '[Service]\n%b\n' "$*" > /etc/systemd/system/app.service.d/gwl.conf
  systemctl daemon-reload; systemctl reset-failed app 2>/dev/null; systemctl restart app; sleep 1
}
app_reset() {
  rm -rf /etc/systemd/system/app.service.d
  systemctl daemon-reload; systemctl stop app 2>/dev/null; systemctl reset-failed app 2>/dev/null
  systemctl start app; wait_for 'systemctl is-active -q app' 10
}
app_pid() { systemctl show -p MainPID --value app; }

# wait_for '<cmd>' <seconds>
wait_for() { local i; for i in $(seq 1 $(( $2 * 5 ))); do eval "$1" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }

# loop filesystems: loopfs NAME SIZE_MB [inode_count]  -> mounted at /srv/NAME
loopfs() {
  local n=$1 mb=$2 ino=${3:-}
  mkdir -p $LOOPDIR /srv/$n
  mountpoint -q /srv/$n && return 0
  truncate -s ${mb}M $LOOPDIR/$n.img
  mkfs.ext4 -q -F ${ino:+-N $ino} -m 0 $LOOPDIR/$n.img
  mount -o loop $LOOPDIR/$n.img /srv/$n
}
unloopfs() { umount -l /srv/$1 2>/dev/null; rm -f $LOOPDIR/$1.img; rmdir /srv/$1 2>/dev/null; true; }

# fill_to MOUNT PCT [file]: one fallocate'd file so the mount reaches PCT% used (as df computes it)
fill_to() {
  local m=$1 p=$2 f=${3:-$1/gwl-fill.bin}
  python3 - "$m" "$p" "$f" <<'PY'
import os, sys
m, p, f = sys.argv[1], float(sys.argv[2]), sys.argv[3]
s = os.statvfs(m); bs = s.f_frsize
total, free, avail = s.f_blocks*bs, s.f_bfree*bs, s.f_bavail*bs
used = total - free
cur = 0
if os.path.exists(f): cur = os.stat(f).st_blocks*512
used -= cur          # usage without our file
avail += cur         # space our file holds counts as available
need = int(p/100.0*(used+avail) - used) if p < 100 else avail
need = max(0, min(need, avail - (0 if p >= 100 else 4096)))
with open(f, "wb") as fh:
    if need: os.posix_fallocate(fh.fileno(), 0, need)
s = os.statvfs(m); u = (s.f_blocks - s.f_bfree)*bs
print("%s now %.1f%% used" % (m, 100.0*u/(u + s.f_bavail*bs)))
PY
}
unfill() { rm -f "$1"/gwl-fill*.bin; }

# ssh as labuser from a given local source address; tty=1 makes a real login session (utmp)
lab_ssh() { local src=$1 tty=$2; shift 2
  ssh -i /root/.ssh/gwlab -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
      -o BatchMode=yes ${src:+-b $src} $([ "$tty" = 1 ] && echo -tt || echo -T) labuser@${TARGET:-127.0.0.1} "$@"; }
forget_logins() { sed -i '/labuser/d' $STATE/known-logins 2>/dev/null; true; }

# docker helpers
dk_rm() { docker rm -f $(docker ps -aq --filter name=gwl) >/dev/null 2>&1; true; }
stack() { docker compose -f /opt/stack/compose.yaml "$@"; }
stack_ok() { stack up -d --quiet-pull >/dev/null 2>&1; wait_for '[ "$(stack ps --status running -q | wc -l)" -ge 4 ]' 60; }

# reset_all: put the server back to the lab baseline no matter what a scenario left behind
reset_all() {
  unlisten
  systemctl stop 'gwl-*' 2>/dev/null; systemctl reset-failed 'gwl-*' 2>/dev/null
  rm -f /etc/systemd/system/gwl-*.service; rm -rf /etc/systemd/system/docker.service.d/gwl.conf
  pkill -f gwl-proc 2>/dev/null; pkill -u labuser 2>/dev/null
  rm -f /etc/cron.d/gwl* /etc/sudoers.d/gwl* /etc/ssh/sshd_config.d/*gwl* /etc/ssh/sshd_config.d/00-hardening.conf /etc/ssh/sshd_config.d/01-root.conf /etc/apt/apt.conf.d/99gwl* /etc/ld.so.preload /opt/stack/compose.override.yaml
  [ -f /etc/docker/daemon.json ] && { rm -f /etc/docker/daemon.json; systemctl restart docker; }
  systemctl reload ssh 2>/dev/null
  rm -rf /etc/gwlconf /opt/gwlx /opt/.gwl /opt/gwlbuild /etc/nginx/conf.d/gwl*; gpasswd -d labuser docker >/dev/null 2>&1
  [ -e /swapfile ] && { swapoff /swapfile 2>/dev/null; rm -f /swapfile; sed -i '\#^/swapfile #d' /etc/fstab; }
  timedatectl set-ntp true 2>/dev/null
  crontab -u labuser -r 2>/dev/null
  for u in $(getent passwd | cut -d: -f1 | grep '^gwl'); do userdel -rf "$u" 2>/dev/null; done
  sed -i '/^gwl/d' /etc/passwd /etc/shadow /etc/group 2>/dev/null
  [ -L /etc/resolv.conf ] && [ "$(readlink /etc/resolv.conf)" = ../run/systemd/resolve/stub-resolv.conf ] || ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
  rm -rf /tmp/gwl* /var/tmp/gwl* /dev/shm/gwl* /home/labuser/gwl* /etc/gwl* /etc/nginx/ssl/gwl* /etc/letsencrypt/live/gwl*
  rm -f /run/reboot-required /run/reboot-required.pkgs /var/log/app/gwl* /swapfile.gwl
  for m in $(ls /srv 2>/dev/null); do unloopfs "$m"; done
  mountpoint -q /boot && grep -q "$LOOPDIR/boot" /proc/mounts && umount -l /boot
  unfill /; unfill /var/log; rm -f /var/log/gwl-*
  dk_rm; mustrun "app, docker"; sed -i "s/^login_alerts = .*/login_alerts = new/" /etc/argza/profile.conf
  systemctl daemon-reload
  systemctl is-active -q docker || systemctl start docker
  [ -f /etc/systemd/system/app.service.d/gwl.conf ] && app_reset
  systemctl is-active -q app || app_reset
  stack_ok
  true
}

# mustrun "app, docker": the services line of profile.conf (what `argza setup` question 6 writes)
mustrun() { sed -i "s/^services = .*/services = $*/" /etc/argza/profile.conf; }
# scan_has <regex>: does a root `argza scan --json` (what the owner sees with sudo) report it? prints the line
scan_has() { argza scan --json 2>/dev/null | python3 -c '
import json,sys,re
r=json.load(sys.stdin); hit=0
for f in r["findings"]:
  t=" ".join(str(f.get(k) or "") for k in ("id","status","subject","summary","reason"))
  if re.search(sys.argv[1], t): print("root scan:", t[:300]); hit=1
if not hit: print("root scan: nothing matching", sys.argv[1])' "$1"; }
# watcher_has <regex>: what the watcher's last full scan (last.json) says
watcher_has() { python3 -c '
import json,sys,re
r=json.load(open("/var/lib/argza/last.json")); hit=0
for f in r["findings"]:
  t=" ".join(str(f.get(k) or "") for k in ("id","status","subject","summary","reason"))
  if re.search(sys.argv[1], t): print("watcher last full scan:", t[:300]); hit=1
if not hit: print("watcher last full scan: nothing matching", sys.argv[1])' "$1"; }

# force_full: make the watcher run a full round now (it re-scans when a watched folder changes, here /etc/cron.d).
# Used only in CLEANUP of scenarios whose check runs in the 10-minute full scan, so the "fixed" comes quickly.
force_full() { touch /etc/cron.d/gwl-touch; sleep 0.2; rm -f /etc/cron.d/gwl-touch; }
# loop of busy processes: spin N
spin() { systemd-run -q --unit gwl-spin bash -c "for i in \$(seq 1 $1); do (while :; do :; done) & done; wait"; }
