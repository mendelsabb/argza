#!/bin/bash
# Soak: normal operations on a lab server for N minutes (default 130), as a systemd service that resumes
# after the reboot it does itself. Every action is logged to /var/lib/gwlab/soak-actions.log so each alert
# can be matched to what happened. Nothing here is broken on purpose.
set -u
D=/var/lib/gwlab; ST=$D/soak.state; ACT=$D/soak-actions.log
source /opt/gwlab/vm/lib.sh
TOTAL=$(cat $D/soak.minutes 2>/dev/null || echo 130)
act() { echo "$(date +%s.%N | cut -c1-14) $(date +%T) $*" >> $ACT; }
[ -f $ST ] || { echo "start=$(date +%s)" > $ST; act "soak start ($TOTAL min)"; }
source $ST
if [ "${rebooting:-}" = 1 ]; then sed -i '/^rebooting=/d' $ST; echo "rebooted=1" >> $ST; act "back after reboot"; fi
if [ ! -f /etc/cron.d/soak-jobs ]; then
  act "install cron jobs (tmp cleanup every 2 min, pg_dump every 10 min)"
  cat > /etc/cron.d/soak-jobs <<'C'
*/2 * * * * root find /tmp -maxdepth 1 -name 'soak-*' -mmin +5 -delete; date >> /var/log/soak-cron.log
*/10 * * * * root docker exec stack-db-1 pg_dumpall -U postgres > /var/backups/pg-soak.sql 2>/dev/null
C
fi
done_m=-1
while :; do
  source $ST
  m=$(( ($(date +%s) - start) / 60 ))
  if [ $m -ge $TOTAL ]; then act "soak done"; echo "done=1" >> $ST; systemctl disable gwlab-soak 2>/dev/null; exit 0; fi
  if [ $m -ne $done_m ]; then
    done_m=$m
    for i in 1 2 3 4 5; do curl -s -m 2 http://127.0.0.1:8080/ >/dev/null; curl -s -m 2 http://127.0.0.1:8000/ >/dev/null; done
    echo "soak tmp $m" > /tmp/soak-$m
    if [ $((m % 3)) = 1 ]; then act "non-interactive ssh (monitoring-style) from 127.0.0.1"; lab_ssh '' 0 'uptime' >/dev/null 2>&1; fi
    if [ $m = 5 ]; then act "interactive ssh login from 127.0.0.1"; lab_ssh '' 1 'sleep 3' >/dev/null 2>&1; fi
    if [ $((m % 10)) = 2 ]; then
      act "deploy: compose up -d --build (api code changed)"
      echo "# soak deploy $m" >> /opt/stack/api/app.py
      (cd /opt/stack && docker compose up -d --build >/dev/null 2>&1); act "deploy done"
    fi
    if [ $((m % 10)) = 6 ]; then
      act "docker build (image with apt-get)"
      mkdir -p /opt/soakbuild && printf 'FROM python:3.12-slim\nRUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\nRUN echo build %s > /build.txt\n' "$m" > /opt/soakbuild/Dockerfile
      docker build -q -t soakbuild:$m /opt/soakbuild >/dev/null 2>&1; docker rmi soakbuild:$((m-10)) >/dev/null 2>&1
      act "docker build done"
    fi
    if [ $((m % 10)) = 8 ]; then act "logrotate -f"; curl -s -m 30 'http://127.0.0.1:8080/logmb=5' >/dev/null; logrotate -f /etc/logrotate.d/app; logrotate -f /etc/logrotate.conf; act "logrotate done"; fi
    if [ $((m % 15)) = 12 ]; then act "systemctl restart app"; systemctl restart app; fi
    if [ $m = 25 ]; then
      act "apt-get update && apt-get -y upgrade"
      apt-get update -qq >/dev/null 2>&1; apt-get -y -qq -o Dpkg::Options::=--force-confold upgrade > $D/soak-upgrade.log 2>&1
      act "apt upgrade done: $(grep -c '^Setting up' $D/soak-upgrade.log) packages set up"
    fi
    if [ $m = 30 ]; then act "systemctl restart docker (routine)"; systemctl restart docker; stack_ok; act "docker back"; fi
    if [ $m -ge 65 ] && [ "${rebooted:-}" != 1 ] && [ "${rebooting:-}" != 1 ]; then
      act "sudo reboot"; echo "rebooting=1" >> $ST; sync; systemctl reboot; exit 0
    fi
  fi
  sleep 5
done
