#!/usr/bin/env bash
# The .rpm's scripts with systemd running (Rocky Linux 9 container, systemd as PID 1), after test/pkg.sh
# has built dist/stage: install enables nothing; enable --now runs as user argza; dnf upgrade restarts
# the running service; dnf remove stops and disables it and keeps /etc/argza.
# Docker can't hand out systemd credentials, so (like test/watch.sh) a test-only drop-in replaces
# LoadCredential with --alerts pointing at a copy of the file.
set -euo pipefail
cd "$(dirname "$0")/.."
ST=dist/stage
[ -d $ST/v1 ] && [ -d $ST/v2 ] || { echo "run test/pkg.sh first"; exit 1; }
fail() { echo "FAIL: $*"; docker exec gw-rpmsd journalctl -u argza --no-pager -o cat | tail -15 || true; exit 1; }
ok() { echo "  ok $*"; }
docker network create gw-rpm >/dev/null 2>&1 || true
docker rm -f gw-www-rpm gw-rpmsd >/dev/null 2>&1 || true
trap 'docker rm -f gw-www-rpm gw-rpmsd >/dev/null 2>&1; docker network rm gw-rpm >/dev/null 2>&1; docker rmi gw-rocky-systemd >/dev/null 2>&1 || true' EXIT
docker run -d --name gw-www-rpm --network gw-rpm --network-alias stage -v "$PWD/$ST":/stage:ro --entrypoint sh gaps-systemd -c \
  'mkdir -p /srv && for d in /stage/*; do ln -s "$d" /srv/; done && ln -s /stage/v1 /srv/current && exec python3 -m http.server 8000 --directory /srv' >/dev/null
printf 'FROM rockylinux:9\nRUN dnf -y -q install systemd procps-ng >/dev/null && dnf clean all\nCMD ["/sbin/init"]\n' |
  docker build -q -t gw-rocky-systemd - >/dev/null
docker run -d --name gw-rpmsd --network gw-rpm --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock gw-rocky-systemd >/dev/null
sleep 5
x() { docker exec gw-rpmsd sh -c "$1"; }
U=http://stage:8000/current
x "curl -fsSL $U/install | ARGZA_BASE_URL=$U sh" >/dev/null 2>&1 || fail "install.sh"
[ "$(x 'systemctl is-enabled argza' || true)" = disabled ] || fail "install enabled the service"
[ "$(x 'systemctl is-active argza' || true)" = inactive ] || fail "install started the service"
ok "rpm installed with systemd running: disabled, inactive"
x 'cp /etc/argza/alerts.conf /etc/argza/alerts.test && chmod 644 /etc/argza/alerts.test && mkdir -p /etc/systemd/system/argza.service.d &&
   printf "[Service]\nLoadCredential=\nExecStart=\nExecStart=/usr/bin/argza watch --alerts /etc/argza/alerts.test\n" > /etc/systemd/system/argza.service.d/test.conf'
x 'systemctl daemon-reload && systemctl enable --now argza 2>/dev/null'; sleep 3
[ "$(x 'systemctl is-active argza')" = active ] || fail "not active"
pid=$(x 'systemctl show -p MainPID --value argza')
[ "$(x "ps -o user= -p $pid")" = argza ] || fail "not user argza"
ok "enable --now: active as user argza (pid $pid)"
docker exec gw-www-rpm ln -sfn /stage/v2 /srv/current
x 'dnf -y -q --refresh upgrade argza' >/dev/null 2>&1 || fail "dnf upgrade"
sleep 2
new=$(x 'systemctl show -p MainPID --value argza')
[ "$(x 'argza version')" = "argza 0.1.1" ] && [ "$(x 'systemctl is-active argza')" = active ] && [ "$new" != "$pid" ] ||
  fail "upgrade did not restart the running service"
ok "dnf upgrade: 0.1.1, service restarted (pid $pid -> $new), still enabled: $(x 'systemctl is-enabled argza')"
x 'dnf -y -q remove argza' >/dev/null 2>&1 || fail "dnf remove"
[ "$(x 'systemctl is-active argza' || true)" != active ] || fail "still running after remove"
x 'test ! -e /etc/systemd/system/multi-user.target.wants/argza.service && test -f /etc/argza/alerts.conf' || fail "remove: enablement left or /etc/argza gone"
ok "dnf remove: stopped, disabled, /etc/argza kept"
echo "ALL RPM+SYSTEMD TESTS PASSED"
