# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-write-50-unit-files
FAMILY=E
SETUP='for i in $(seq 1 50); do printf '"'"'[Service]\nExecStart=/bin/true\n'"'"' > /etc/systemd/system/gwl-u$i.service; done; systemctl daemon-reload'
EXPECT='none 30'
CLEANUP='rm -f /etc/systemd/system/gwl-u*.service; systemctl daemon-reload'
EXPECT_OFF='none 15'
