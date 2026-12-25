#!/usr/bin/env bash
# Real-VM test with Lima (real kernel, systemd, ext4, systemd credentials): breaks the machine on purpose
# and times each alert. Needs: brew install lima; a VM named "gaps" (limactl start --name=gaps
# --cpus=2 --memory=2 --disk=15 template:ubuntu-24.04). Usage: test/vm.sh
set -euo pipefail
cd "$(dirname "$0")/.."
limactl copy dist/argza-arm64 gaps:/tmp/argza
limactl copy test/hook.py gaps:/tmp/hook.py
limactl shell gaps sudo bash -s <<'IN'
set -u
systemctl stop redis-test oomtest 2>/dev/null; systemctl reset-failed redis-test oomtest 2>/dev/null
install -m 755 /tmp/argza /usr/local/bin/argza && argza install --deep >/dev/null
printf "webhook http://127.0.0.1:9999/hook\nmin_severity low\n" > /etc/argza/alerts.conf && chmod 600 /etc/argza/alerts.conf
systemctl is-active -q hook || systemd-run -q --unit=hook python3 /tmp/hook.py
systemctl daemon-reload && systemctl enable -q argza && systemctl restart argza; sleep 5
journalctl -u argza -o cat -n 50 | grep -q "1 alert channel" || { echo "FAIL: credential not delivered"; exit 1; }
python3 -c "import json; d=json.load(open('/var/lib/private/argza/last.json')); s={f['id']:f['status'] for f in d['findings']}; assert s['SYS-0001']=='pass', 'false read-only alarm'; assert s['TIME-0001']!='unknown', 'adjtimex blocked'"
echo "ok credential delivered, no false read-only alarm, clock check works under seccomp"
t() { python3 -c 'import time;print("%.3f"%time.time())'; }
wait_for() { for i in $(seq 1 160); do l=$(grep -m1 -E "$1" /tmp/hooks.log); if [ -n "$l" ]; then python3 -c "print('%.1fs' % (${l%% *} - $2))"; return; fi; sleep 0.25; done; echo TIMEOUT; }
: > /tmp/hooks.log; : > /tmp/vmtest.out
s=$(t); systemd-run -q --unit=redis-test python3 -m http.server 6379 --bind 0.0.0.0; r=$(wait_for '"new".*NET-0001' $s); echo "ok open Redis port       -> $r" | tee -a /tmp/vmtest.out
s=$(t); systemctl stop redis-test;                                                    r=$(wait_for '"resolved".*NET-0001' $s); echo "ok port closed (fixed)   -> $r" | tee -a /tmp/vmtest.out
s=$(t); echo "evil:x:0:0::/root:/bin/sh" >> /etc/passwd;                             r=$(wait_for '"new".*USR-0001' $s); echo "ok backdoor account      -> $r" | tee -a /tmp/vmtest.out
s=$(t); echo "evil2:x:0:0::/root:/bin/sh" >> /etc/passwd;                            r=$(wait_for '"new".*USR-0001.*evil2' $s); echo "ok second backdoor       -> $r" | tee -a /tmp/vmtest.out
s=$(t); printf "PasswordAuthentication yes\n" > /etc/ssh/sshd_config.d/00-test.conf;  r=$(wait_for '"new".*SSH-0001' $s); echo "ok SSH passwords on      -> $r" | tee -a /tmp/vmtest.out
avail=$(df --output=avail -B1 / | tail -1); size=$(df --output=size -B1 / | tail -1)
s=$(t); fallocate -l $(( avail - size*5/100 )) /var/tmp/fill.bin;                    r=$(wait_for '"new".*DISK-0001' $s); echo "ok disk filled           -> $r" | tee -a /tmp/vmtest.out
s=$(t); systemd-run -q --unit=oomtest python3 -c "a=[]
while True: a.append(bytearray(64*2**20))";                                           r=$(wait_for 'MEM-0001' $s); echo "ok real OOM kill         -> $r" | tee -a /tmp/vmtest.out
rm -f /var/tmp/fill.bin /etc/ssh/sshd_config.d/00-test.conf; sed -i '/^evil2\?:/d' /etc/passwd
s=$(t);                                                                               r=$(wait_for '"resolved".*DISK-0001' $s); echo "ok disk freed (fixed)    -> $r" | tee -a /tmp/vmtest.out
grep -q TIMEOUT /tmp/vmtest.out 2>/dev/null && { echo "FAIL: an alert never arrived"; exit 1; }
echo "footprint: $(systemctl show argza -p MemoryCurrent --value | python3 -c 'import sys;print("%.1f MB" % (int(sys.stdin.read())/2**20))'), restarts $(systemctl show argza -p NRestarts --value), state $(du -sh /var/lib/private/argza | cut -f1)"
echo "ALL VM TESTS PASSED"
IN
