#!/usr/bin/env bash
# Service test on a real systemd machine: install, sandbox score, alert latency, resolve, footprint, no leaks.
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH=$(docker version -f '{{.Server.Arch}}')
docker build -q -t gaps-systemd test/systemd >/dev/null
docker rm -f gaps-vm >/dev/null 2>&1 || true
docker run -d --name gaps-vm --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -v "$PWD/dist":/opt/dist:ro gaps-systemd >/dev/null
trap 'docker rm -f gaps-vm >/dev/null 2>&1 || true' EXIT
sleep 6
x() { docker exec gaps-vm sh -c "$1"; }
fail() { echo "FAIL: $*"; x 'journalctl -u argza --no-pager -o cat | tail -20'; exit 1; }

echo "== install as a service"
x "install -m 755 /opt/dist/argza-$ARCH /usr/local/bin/argza && argza install >/dev/null"
x 'printf "webhook http://127.0.0.1:9999/hook\nmin_severity low\n" > /etc/argza/alerts.conf'
# systemd credentials don't work inside Docker; on a real VM LoadCredential delivers the file. Test-only override:
x 'mkdir -p /etc/gaps-test && cp /etc/argza/alerts.conf /etc/gaps-test/alerts.conf && chmod 644 /etc/gaps-test/alerts.conf && mkdir -p /etc/systemd/system/argza.service.d &&
   printf "[Service]\nExecStart=\nExecStart=/usr/local/bin/argza watch --alerts /etc/gaps-test/alerts.conf\n" > /etc/systemd/system/argza.service.d/test.conf'
x 'systemctl daemon-reload && systemctl enable --now argza 2>/dev/null' ; sleep 3
[ "$(x 'systemctl is-active argza')" = active ] || fail "service not active"
x 'journalctl -u argza -o cat | grep -q "1 alert channel"' || fail "alert channel not loaded"
echo "  ok active, 1 alert channel"
score=$(x 'systemd-analyze security argza 2>/dev/null | tail -1')
echo "  systemd sandbox: $score"

alert_after() { # $1 = grep pattern, $2 = start time; prints seconds until the alert arrived
  for i in $(seq 1 60); do
    t=$(x "grep -m1 '$1' /root/hooks.log | cut -d' ' -f1" || true)
    if [ -n "$t" ]; then python3 -c "print(f'{$t-$2:.1f}')"; return; fi
    sleep 0.25
  done
  echo timeout
}

echo "== alert speed"
x ': > /root/hooks.log'
t0=$(x 'date +%s.%N'); x 'nohup python3 -m http.server 6379 --bind 0.0.0.0 >/dev/null 2>&1 &'
d=$(alert_after '"event":"new".*NET-0001' "$t0"); [ "$d" != timeout ] || fail "no alert for exposed Redis"
echo "  ok exposed Redis port -> alert in ${d}s"
t0=$(x 'date +%s.%N'); x 'pkill -f "http[.]server 6379"'
d=$(alert_after '"event":"resolved".*NET-0001' "$t0"); [ "$d" != timeout ] || fail "no resolved alert"
echo "  ok port closed -> resolved in ${d}s"
x 'printf "PasswordAuthentication no\n" > /etc/ssh/sshd_config.d/00-hardening.conf'; sleep 4; x ': > /root/hooks.log'
t0=$(x 'date +%s.%N'); x 'printf "PasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-hardening.conf'
d=$(alert_after '"event":"new".*SSH-0001' "$t0"); [ "$d" != timeout ] || fail "no alert after SSH config change"
echo "  ok someone turns SSH passwords on -> alert in ${d}s (inotify)"
x 'printf "x:x:0:0::/root:/bin/sh\n" >> /etc/passwd'; t0=$(x 'date +%s.%N')
d=$(alert_after '"event":"new".*USR-0001' "$t0"); [ "$d" != timeout ] || fail "no alert for new UID 0 account"
echo "  ok backdoor UID-0 account added -> alert in ${d}s"
n=$(x 'grep -c "\"event\"" /root/hooks.log'); [ "$n" -le 6 ] || fail "too many alerts ($n): should alert once per change"

echo "== footprint after 60 s"
sleep 60
mem=$(x 'systemctl show argza -p MemoryCurrent --value'); cpu=$(x 'systemctl show argza -p CPUUsageNSec --value')
up=$(x 'ps -o etimes= -p $(systemctl show -p MainPID --value argza)')
disk=$(x 'du -sbL /var/lib/argza/ | cut -f1')
python3 - "$mem" "$cpu" "$up" "$disk" <<'PY'
import sys
mem, cpu, up, disk = (int(x) for x in sys.argv[1:])
print(f"  memory {mem/2**20:.1f} MB (hard cap 64 MB) · CPU {cpu/1e9/up*100:.2f}% of one core avg · state on disk {disk/1024:.0f} KB")
assert mem < 48*2**20, "memory over 48 MB"
assert cpu/1e9/up < 0.05, "CPU over 5%"
assert disk < 2*2**20, "state over 2 MB"
PY
echo "== never breaks or leaks"
x 'command -v ss >/dev/null' || fail "ss missing in test image"
if x 'ss -ltnpu | grep -q argza'; then fail "argza is listening on a port"; fi
x 'journalctl -u argza -o cat | grep -q "127.0.0.1:9999"' && fail "alert URL leaked into the journal" || true
x 'test -f /var/lib/argza/state.json' || fail "no state file"
x ': > /root/hooks.log'
x 'kill -9 $(systemctl show -p MainPID --value argza)'; sleep 12
[ "$(x 'systemctl is-active argza')" = active ] || fail "did not restart after being killed"
echo "  ok no listening port, alert URL never logged, restarts itself after kill -9"
x 'systemctl restart argza'; sleep 8
n=$(x 'grep -c "\"event\":\"new\"" /root/hooks.log' || true)
[ "${n:-0}" = 0 ] || { x 'cat /root/hooks.log'; fail "restart re-announced $n open problem(s)"; }
x 'journalctl -u argza -o cat | grep -q "restored state"' || fail "state not restored"
echo "  ok kill -9 and restart: open problems remembered, nothing re-announced"
echo "== an alert during an outage survives a hard kill"
x 'systemctl stop hook'; x ': > /root/hooks.log'
x 'nohup python3 -m http.server 11211 --bind 0.0.0.0 >/dev/null 2>&1 &'
for i in $(seq 1 40); do x 'journalctl -u argza -o cat | grep -q "NET-0001.*will retry"' && break; sleep 0.5; done
x 'journalctl -u argza -o cat | grep -q "NET-0001.*will retry"' || fail "undelivered alert not kept for retry"
x 'ls /var/lib/argza/outbox-*.json >/dev/null' || fail "outbox not on disk"
x 'kill -9 $(systemctl show -p MainPID --value argza)'; sleep 2; x 'systemctl start hook'
d=$(alert_after '"event":"new".*NET-0001' "$(x 'date +%s.%N')"); [ "$d" != timeout ] || fail "alert lost: outage + kill -9"
x 'pkill -f "http[.]server 11211"'
echo "  ok receiver down, kill -9, receiver back: the alert arrived ${d}s after"
echo "ALL SERVICE TESTS PASSED"
