#!/bin/bash
# Real-VM test of the new checks. Runs as root on the Lima test VM. Restores everything at the end.
set -u
BIN=/Users/mendelsabb/projects/argza/dist/argza-arm64
HOOK=/Users/mendelsabb/projects/argza/test/hook.py
LOG=/tmp/hooks.log
pass=0; fail=0
ok()  { echo "  PASS $*"; pass=$((pass+1)); }
bad() { echo "  FAIL $*"; fail=$((fail+1)); }

# wait_for <regex> <timeout s>: prints seconds until a matching alert arrived
wait_for() {
  local re="$1" max="$2" t0=$(date +%s.%N)
  while :; do
    if grep -qE "$re" "$LOG" 2>/dev/null; then
      python3 -c "print('%.1f' % ($(date +%s.%N) - $t0))"; return 0; fi
    if (( $(date +%s) - ${t0%.*} > max )); then echo timeout; return 1; fi
    sleep 0.2
  done
}
alert_text() { grep -E "$1" "$LOG" | tail -1 | python3 -c 'import sys,json
l=sys.stdin.read().split(" ",1)[1]; d=json.loads(l); print("     ->", (d.get("text") or str(d))[:200].replace("\n"," | "))'; }

echo "== setup (your service is reconfigured for the test, restored at the end)"
install -m 755 "$BIN" /usr/local/bin/argza
argza install >/dev/null   # rewrites the unit (now: its own system user), keeps alerts.conf
id argza >/dev/null 2>&1 && ok "system user argza exists: $(getent passwd argza | cut -d: -f1,7)" || bad "no argza user"
rm -f $LOG; python3 "$HOOK" & HOOKPID=$!
mkdir -p /etc/argza-test
printf "webhook http://127.0.0.1:9999/hook\nmin_severity low\n" > /etc/argza-test/alerts.conf; chmod 600 /etc/argza-test/alerts.conf
mkdir -p /etc/systemd/system/argza.service.d
printf "[Service]\nLoadCredential=\nLoadCredential=alerts:/etc/argza-test/alerts.conf\n" > /etc/systemd/system/argza.service.d/zz-test.conf
HADPROFILE=no; [ -f /etc/argza/profile.conf ] && { HADPROFILE=yes; cp /etc/argza/profile.conf /tmp/profile.bak; }
echo "services = cron" >> /etc/argza/profile.conf
systemctl daemon-reload; systemctl restart argza; sleep 6
systemctl is-active argza >/dev/null && ok "sandboxed service running with the new version" || bad "service not running"
journalctl -u argza -o cat -n 3 --no-pager | sed 's/^/     /'

echo "== the new checks in a normal scan (root)"
argza scan --json | python3 -c '
import json,sys
for f in json.load(sys.stdin)["findings"]:
  if f["id"] in ("SVC-0001","SVC-0003","AUTH-0001","USR-0003","DISK-0003","DISK-0004"):
    print("     %-9s %-7s %s" % (f["id"], f["status"], f.get("summary") or f.get("reason")))'

echo "== A. new login from a new address"
: > $LOG
sudo -u mendelsabb ssh-keygen -q -N "" -f /tmp/gwk -C argza-test-key
AK=/home/mendelsabb.linux/.ssh/authorized_keys; [ -f $AK ] || AK=$(getent passwd mendelsabb | cut -d: -f6)/.ssh/authorized_keys
cp $AK /tmp/ak.bak; cat /tmp/gwk.pub >> $AK
sudo -u mendelsabb ssh -tt -i /tmp/gwk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null mendelsabb@127.0.0.1 sleep 10 >/dev/null 2>&1 &
s=$(wait_for 'AUTH-0001|logged in from 127.0.0.1' 20) && ok "login alert in ${s}s" || bad "no login alert"
alert_text 'logged in'
sleep 12; : > $LOG
sudo -u mendelsabb ssh -tt -i /tmp/gwk -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null mendelsabb@127.0.0.1 sleep 6 >/dev/null 2>&1
sleep 4; grep -q 'logged in' $LOG && bad "alerted again for a known address" || ok "second login from the same address: no alert (no noise)"
grep -qiE 'fixed.*logged in' $LOG && bad "sent 'fixed' for a login" || ok "no 'fixed' message when the session ended"
cp /tmp/ak.bak $AK; rm -f /tmp/gwk /tmp/gwk.pub

echo "== B. new user account"
: > $LOG
useradd -m -s /bin/bash gwtest
s=$(wait_for 'new account gwtest' 20) && ok "new account alert in ${s}s" || bad "no new-account alert"
alert_text 'new account'
userdel -r gwtest 2>/dev/null; sleep 5
grep -qiE 'Fixed.*gwtest' $LOG && bad "sent 'fixed' for an account event" || ok "no 'fixed' noise after deleting it"

echo "== C. a service fails"
printf "[Service]\nExecStart=/bin/false\n" > /etc/systemd/system/gw-broken.service; systemctl daemon-reload
: > $LOG; systemctl start gw-broken 2>/dev/null
s=$(wait_for 'gw-broken has failed' 20) && ok "failed-service alert in ${s}s" || bad "no failed-service alert"
alert_text 'gw-broken has failed'
systemctl reset-failed gw-broken
s=$(wait_for 'Fixed.*gw-broken' 20) && ok "'fixed' after reset in ${s}s" || bad "no fixed message"

echo "== D. a service crash-loops"
printf "[Unit]\nStartLimitIntervalSec=0\n[Service]\nExecStart=/bin/sh -c 'sleep 1; exit 1'\nRestart=always\nRestartSec=1\n" > /etc/systemd/system/gw-loop.service
systemctl daemon-reload; : > $LOG; systemctl start gw-loop
s=$(wait_for 'gw-loop' 45) && ok "crash-loop alert in ${s}s (checked every 15 s)" || bad "no crash-loop alert"
alert_text 'gw-loop'
systemctl stop gw-loop; rm -f /etc/systemd/system/gw-loop.service /etc/systemd/system/gw-broken.service; systemctl daemon-reload; systemctl reset-failed 2>/dev/null

echo "== E. an important service stops (profile: services = cron)"
: > $LOG; systemctl stop cron
s=$(wait_for 'important service cron' 20) && ok "important-service alert in ${s}s" || bad "no important-service alert"
alert_text 'important service cron'
grep -q CRITICAL $LOG && ok "sent as CRITICAL" || bad "not critical"
systemctl start cron
s=$(wait_for 'Fixed.*cron' 20) && ok "'fixed' after start in ${s}s" || bad "no fixed for cron"

echo "== F. deleted file still held open (root scan)"
python3 -c "
import os,time
f=open('/var/tmp/gwbig','wb'); f.write(b'0'*(300*1024*1024)); f.flush(); os.remove('/var/tmp/gwbig'); time.sleep(40)" &
sleep 5
argza scan --json | python3 -c '
import json,sys
for f in json.load(sys.stdin)["findings"]:
  if f["id"]=="DISK-0004" and f["status"]!="pass": print("     ->", f["summary"]); print("     fix:", f["fix"]["commands"][0])' | tee /tmp/d4
grep -q gwbig /tmp/d4 && ok "deleted-but-open 300 MB file found" || bad "deleted file not found"

if [ "${SKIP_DISK:-}" = 1 ]; then echo "== G. skipped (SKIP_DISK=1)"; else
echo "== G. disk filling up (prediction needs 5 min of history)"
: > $LOG
for i in $(seq 1 13); do fallocate -l 150M /var/tmp/gwfill.$i; sleep 30; done &
FILL=$!
s=$(wait_for 'will be full in' 480) && ok "fill-up prediction alert after ${s}s of filling" || bad "no prediction"
alert_text 'will be full in'
kill $FILL 2>/dev/null; wait $FILL 2>/dev/null; rm -f /var/tmp/gwfill.*
s=$(wait_for 'Fixed.*will be full' 400) && ok "'fixed' once the growth stopped (${s}s)" || echo "  note: no 'fixed' yet for the prediction (needs the growth to flatten in the window)"
fi

echo "== H. structured journal fields"
n=$(journalctl -u argza ARGZA_EVENT=new --since "-15min" -o json --no-pager | wc -l)
[ "$n" -gt 0 ] && ok "$n events filterable with ARGZA_EVENT=new" || bad "no structured journal fields"
journalctl -u argza ARGZA_CHECK=USR-0003 --since "-15min" -o json --no-pager | tail -1 | python3 -c 'import sys,json
d=json.loads(sys.stdin.read() or "{}"); print("     ->", {k:d.get(k) for k in ("ARGZA_CHECK","ARGZA_SEVERITY","PRIORITY","MESSAGE_ID")})'

echo "== I. AI tools over MCP (as an assistant would call them)"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"self_check","arguments":{}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_timeline","arguments":{"since_hours":1}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_changes","arguments":{"since":"day-one"}}}' \
  | argza mcp | python3 -c '
import sys,json
for l in sys.stdin:
  m=json.loads(l)
  if m["id"]==1: continue
  r=m["result"]; sc=r.get("structuredContent",{})
  if m["id"]==2: print("     self_check: watching=%s open=%s blind=%s" % (sc.get("watching"), sc.get("open"), sc.get("blind")))
  if m["id"]==3: print("     timeline: %d events in the last hour, e.g. %s" % (len(sc.get("events",[])), [e["id"]+" "+e["event"] for e in sc.get("events",[])[:4]]))
  if m["id"]==4: print("     changes:", r["content"][0]["text"][:160] if r.get("isError") else "%d changes since day one" % len(sc.get("changes",[])))
' | tee /tmp/mcp.out
grep -q "watching=True" /tmp/mcp.out && ok "self_check sees the watcher" || bad "self_check"
grep -qE "timeline: [1-9]" /tmp/mcp.out && ok "timeline returns events" || bad "timeline empty"

echo "== J. what changed since day one"
argza changes | sed 's/\x1b\[[0-9;]*m//g' | head -14

echo "== footprint"
systemctl show argza -p MemoryCurrent -p NRestarts | sed 's/^/     /'
systemd-analyze security argza 2>/dev/null | tail -1 | sed 's/^/     /'

echo "== restore your setup"
kill $HOOKPID 2>/dev/null
rm -rf /etc/argza-test /etc/systemd/system/argza.service.d/zz-test.conf
rmdir /etc/systemd/system/argza.service.d 2>/dev/null
if [ $HADPROFILE = yes ]; then cp /tmp/profile.bak /etc/argza/profile.conf; else rm -f /etc/argza/profile.conf; fi
sed -i '/127.0.0.1/d' /var/lib/private/argza/known-logins 2>/dev/null
systemctl daemon-reload; systemctl restart argza; sleep 3
systemctl is-active argza >/dev/null && ok "your service restored (alerts go to your phone again)" || bad "restore failed"
echo "RESULT: $pass passed, $fail failed"
