# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-nightly-backup-fails
FAMILY=G
SETUP='printf '"'"'[Unit]\nDescription=Nightly backup\n[Service]\nType=oneshot\nExecStart=/bin/sh -c "echo pg_dump: connection refused >&2; exit 1"\n'"'"' > /etc/systemd/system/gwl-backup.service && systemctl daemon-reload && systemctl start gwl-backup 2>/dev/null; true'
EXPECT='new SVC-0001 subject=^gwl-backup.service$ sev=high within 10'
FIXCHECK='auto connection refused|gwl-backup'
CLEANUP='systemctl reset-failed gwl-backup; rm -f /etc/systemd/system/gwl-backup.service; systemctl daemon-reload'
EXPECT_OFF='resolved SVC-0001 subject=^gwl-backup.service$ within 15'
