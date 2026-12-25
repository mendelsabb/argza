# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-unattended-upgrades-off
FAMILY=E
SETUP='printf '"'"'APT::Periodic::Unattended-Upgrade "0";\n'"'"' > /etc/apt/apt.conf.d/99gwl-off'
EXPECT='new UPD-0001 sev=high within 15'
CLEANUP='rm -f /etc/apt/apt.conf.d/99gwl-off'
EXPECT_OFF='resolved UPD-0001 within 15'
