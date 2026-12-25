# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-unit-runs-from-hidden-dir
FAMILY=F
SETUP='mkdir -p /opt/.gwl && cp /bin/sleep /opt/.gwl/d && printf '"'"'[Service]\nExecStart=/opt/.gwl/d 600\n[Install]\nWantedBy=multi-user.target\n'"'"' > /etc/systemd/system/gwl-hid.service && systemctl daemon-reload && systemctl enable --now gwl-hid 2>/dev/null'
EXPECT='new IOC-0003 within 15'
CLEANUP='systemctl disable --now gwl-hid 2>/dev/null; rm -rf /etc/systemd/system/gwl-hid.service /opt/.gwl; systemctl daemon-reload'
EXPECT_OFF='resolved IOC-0003 within 15'
