# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-deleted-log-held-open
FAMILY=A
TIER=full
SETUP='curl -s -m 120 '"'"'http://127.0.0.1:8080/logmb=400'"'"' >/dev/null; rm -f /var/log/app/app.log'
EXPECT='new DISK-0004 within fullscan'
PROBE='watcher_has DISK-0004; scan_has DISK-0004'
FIXCHECK=auto
CLEANUP='systemctl restart app; force_full'
EXPECT_OFF='allow resolved DISK-0004
none 15'
NOTE='logrotate-style delete without a restart: 400 MB still held by app.service (owned by appuser)'
