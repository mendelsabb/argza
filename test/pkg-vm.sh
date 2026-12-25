#!/usr/bin/env bash
# The package on a real Ubuntu 24.04 machine (Lima VM, real systemd, credentials, reboot), after test/pkg.sh
# has built dist/stage. Never use your own test VM: this one is made for it and deleted after.
#
#   limactl start --name=gw-pkg template:ubuntu-24.04 --tty=false
#   test/pkg-vm.sh            (VM=gw-pkg)
#   limactl delete -f gw-pkg
#
# 1. migration: a hand install (`argza install --deep`, enabled, running) is replaced by the package;
#    still enabled + running, now /usr/bin/argza as user argza, deep mode kept, alerts.conf untouched;
#    survives a reboot
# 2. stock unattended-upgrades does NOT take argza updates; after `argza auto-update on` it does
# 3. purge stops and disables the service and keeps /etc/argza
# 4. fresh install enables nothing; menu option 4 turns it on without copying the binary or writing /etc
# 5. a second copy of argza refuses to install over the package
set -euo pipefail
cd "$(dirname "$0")/.."
VM=${VM:-gw-pkg}
ST=dist/stage
[ -d $ST/v1 ] && [ -d $ST/v2 ] || { echo "run test/pkg.sh first"; exit 1; }
x() { limactl shell --workdir / "$VM" sudo sh -c "$1"; }
fail() { echo "FAIL: $*"; x 'journalctl -u argza --no-pager -o cat | tail -15' || true; exit 1; }
ok() { echo "  ok $*"; }
docker rm -f gw-www-vm >/dev/null 2>&1 || true
# the served tree lives inside the container (symlinks to the mounted builds), so flipping "current" from
# v1 to v2 is instant: a symlink changed on the Mac side can be cached stale by Docker's file sharing
docker run -d --name gw-www-vm -p 127.0.0.1:18080:8000 -v "$PWD/$ST":/stage:ro --entrypoint sh gaps-systemd -c \
  'mkdir -p /srv && for d in /stage/*; do ln -s "$d" /srv/; done && ln -s /stage/v1 /srv/current && exec python3 -m http.server 8000 --directory /srv' >/dev/null
flip() { docker exec gw-www-vm ln -sfn "/stage/$1" /srv/current; }
trap 'docker rm -f gw-www-vm >/dev/null 2>&1 || true' EXIT
BASE=http://host.lima.internal:18080/current
INSTALL="curl -fsSL $BASE/install | ARGZA_BASE_URL=$BASE sh"
sleep 1
x "curl -fsS $BASE/argza.asc | grep 'BEGIN PGP PUBLIC KEY' >/dev/null" || fail "VM can't reach the staging server"
ARCH=$(x 'dpkg --print-architecture')
# on duty = the service is active AND its heartbeat was written after it (re)started (a heartbeat left by
# an earlier process, or from before a reboot, doesn't count) AND `argza status` says so
on_duty() {
  for _ in $(seq 1 90); do
    if x 'systemctl -q is-active argza && t=$(systemctl show -p ActiveEnterTimestamp --value argza) &&
          [ "$(stat -c %Y /var/lib/argza/heartbeat)" -ge "$(date -d "$t" +%s)" ] &&
          argza status | grep -q "on duty"' 2>/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}

echo "== 0. clean slate (throwaway VM; makes this script re-runnable)"
x 'systemctl disable --now argza 2>/dev/null; apt-get purge -y -qq argza >/dev/null 2>&1;
   rm -rf /etc/argza /var/lib/argza /var/lib/private/argza /usr/local/bin/argza /etc/systemd/system/argza.service* \
     /etc/sysusers.d/argza.conf /etc/apt/sources.list.d/argza.sources /etc/apt/keyrings/argza.asc \
     /etc/apt/apt.conf.d/51argza-auto-update /var/lib/apt/lists/host.lima.internal*; userdel argza 2>/dev/null; systemctl daemon-reload; true'
echo "== 1. migration from a hand install"
limactl copy $ST/pkg-0.1.0/build/argza-linux-$ARCH "$VM":/tmp/argza
x 'install -m 755 /tmp/argza /usr/local/bin/argza && /usr/local/bin/argza install --deep >/dev/null &&
   echo "# marker-secret-123 (pretend this is a webhook token)" >> /etc/argza/alerts.conf &&
   systemctl daemon-reload && systemctl enable --now argza 2>/dev/null'
on_duty || fail "hand install not on duty"
x 'systemctl show -p ExecStart argza' | grep /usr/local/bin/argza >/dev/null || fail "hand install layout"
ok "hand install: /usr/local/bin + /etc unit, --deep, enabled, on duty"
out=$(x "$INSTALL" 2>&1) || { echo "$out"; fail "install.sh"; }
echo "$out" | sed 's/^/     | /'
x 'test ! -e /etc/systemd/system/argza.service && test ! -e /usr/local/bin/argza' || fail "hand install left behind"
[ "$(x 'systemctl is-enabled argza')" = enabled ] || fail "not enabled after migration"
x 'systemctl show -p FragmentPath argza' | grep /usr/lib/systemd/system/argza.service >/dev/null || fail "not the packaged unit"
on_duty || fail "not on duty after migration"
pid=$(x 'systemctl show -p MainPID --value argza')
[ "$(x "readlink /proc/$pid/exe")" = /usr/bin/argza ] || fail "not running /usr/bin/argza"
[ "$(x "ps -o user= -p $pid")" = argza ] || fail "not running as user argza"
x 'systemctl show -p CapabilityBoundingSet argza' | grep cap_dac_read_search >/dev/null || fail "deep mode lost"
x 'test -f /etc/systemd/system/argza.service.d/deep.conf' || fail "no deep drop-in"
x 'grep -q marker-secret-123 /etc/argza/alerts.conf' || fail "alerts.conf changed"
ok "package took over: enabled, on duty, /usr/bin/argza as user argza, deep kept (drop-in), alerts.conf untouched"
limactl stop "$VM" >/dev/null 2>&1 && limactl start "$VM" --tty=false >/dev/null 2>&1
on_duty || fail "not on duty after reboot"
ok "after a reboot: $(x 'argza status' | grep -o 'on duty.*' | head -1)"

echo "== 2. unattended-upgrades and a third-party repo (0.1.1 published)"
flip v2
x 'apt-get update -qq -o DPkg::Lock::Timeout=300'
echo "     stock Allowed-Origins / Origins-Pattern in 50unattended-upgrades:"
x "sed -n '/^Unattended-Upgrade::Allowed-Origins/,/^};/p; /^Unattended-Upgrade::Origins-Pattern/,/^};/p' /etc/apt/apt.conf.d/50unattended-upgrades" | sed 's/^/     | /'
x 'cat /etc/apt/apt.conf.d/20auto-upgrades' | sed 's/^/     | 20auto-upgrades: /'
dry=$(x 'unattended-upgrade --dry-run -d 2>&1')
echo "$dry" | grep -iE 'allowed origins|packages that will be upgraded|No packages found' | cut -c1-220 | sed 's/^/     | /'
echo "$dry" | grep 'Marking not allowed.*o=argza' | head -1 | cut -c1-220 | sed 's/^/     | /' || true
echo "$dry" | grep -E '^Packages that will be upgraded:.*argza' >/dev/null && fail "stock config would upgrade argza"
ok "stock: unattended-upgrades leaves argza alone"
x 'argza auto-update on' | sed 's/^/     | /'
dry=$(x 'unattended-upgrade --dry-run -d 2>&1')
echo "$dry" | grep -E '^Packages that will be upgraded:' | grep -o 'argza' | sed 's/^/     | will be upgraded: /'
echo "$dry" | grep -E '^Packages that will be upgraded:.*argza' >/dev/null || fail "opt-in did not make argza eligible"
old=$(x 'systemctl show -p MainPID --value argza')
x 'unattended-upgrade -d >/dev/null 2>&1'
[ "$(x 'argza version')" = "argza 0.1.1" ] || fail "unattended-upgrade did not install 0.1.1"
on_duty || fail "not on duty after the upgrade"
new=$(x 'systemctl show -p MainPID --value argza'); [ "$old" != "$new" ] || fail "service not restarted on upgrade"
ok "after 'argza auto-update on': unattended-upgrade installed 0.1.1 and restarted the service (pid $old -> $new)"
x 'argza auto-update off >/dev/null'

echo "== 3. purge"
x 'DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq argza >/dev/null'
[ "$(x 'systemctl is-active argza' || true)" != active ] || fail "still running after purge"
x 'test ! -e /etc/systemd/system/multi-user.target.wants/argza.service && test ! -e /etc/systemd/system/argza.service.d/deep.conf' || fail "enablement/drop-in left"
x 'grep -q marker-secret-123 /etc/argza/alerts.conf' || fail "purge deleted /etc/argza"
ok "purged: stopped, disabled, drop-in gone, /etc/argza/alerts.conf kept"

echo "== 4. fresh install, then menu option 4"
x "$INSTALL" >/dev/null 2>&1 || fail "fresh install.sh"
[ "$(x 'systemctl is-enabled argza' || true)" = disabled ] || fail "fresh install enabled the service"
[ "$(x 'systemctl is-active argza' || true)" = inactive ] || fail "fresh install started the service"
ok "fresh install: disabled, inactive"
x 'systemctl enable --now argza 2>/dev/null'
on_duty || fail "systemctl enable --now: not on duty"
pid=$(x 'systemctl show -p MainPID --value argza')
[ "$(x "ps -o user= -p $pid")" = argza ] || fail "enable --now: not user argza"
ok "systemctl enable --now argza: on duty as user argza"
x 'systemctl disable --now argza 2>/dev/null'
# 4 = watch, y = turn on, 4 = alerts "not now", Enter, q = quit
menu=$(x "printf '4\ny\n4\n\nq\n' | TERM=xterm script -qec argza /dev/null" 2>&1 || true)
echo "$menu" | grep 'copying argza' >/dev/null && fail "menu copied the binary"
x 'test ! -e /usr/local/bin/argza && test ! -e /etc/systemd/system/argza.service' || fail "menu wrote a hand-install layout"
[ "$(x 'systemctl is-enabled argza')" = enabled ] || { echo "$menu" | tail -20; fail "menu did not enable"; }
on_duty || fail "not on duty after menu option 4"
pid=$(x 'systemctl show -p MainPID --value argza')
[ "$(x "ps -o user= -p $pid")" = argza ] || fail "not user argza"
ok "menu option 4: enabled + on duty as user argza, no copy, no /etc unit ($(x 'argza status' | grep -o 'on duty.*' | head -1))"

echo "== 5. another copy can't fight the package"
limactl copy $ST/pkg-0.1.0/build/argza-linux-$ARCH "$VM":/tmp/argza-other
x 'chmod 755 /tmp/argza-other'
out=$(x '/tmp/argza-other install' 2>&1) && fail "a second copy installed over the package"
echo "$out" | grep 'the argza package is installed' >/dev/null || fail "unexpected: $out"
x 'test ! -e /etc/systemd/system/argza.service' || fail "second copy wrote /etc unit"
ok "refused: $out"
echo "ALL VM PACKAGE TESTS PASSED"
