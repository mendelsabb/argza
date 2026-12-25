# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-unit-runs-from-tmp
FAMILY=F
SETUP='cp /bin/sleep /tmp/gwl-d && printf '"'"'[Service]\nExecStart=/tmp/gwl-d 600\n[Install]\nWantedBy=multi-user.target\n'"'"' > /etc/systemd/system/gwl-tmpd.service && systemctl daemon-reload && systemctl enable --now gwl-tmpd 2>/dev/null'
EXPECT='new IOC-0003 within 15
allow new IOC-0001'
CLEANUP='systemctl disable --now gwl-tmpd 2>/dev/null; rm -f /etc/systemd/system/gwl-tmpd.service /tmp/gwl-d; systemctl daemon-reload'
EXPECT_OFF='resolved IOC-0003 within 15
allow resolved IOC-0001'
