# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-unattended-upgrades-removed
FAMILY=E
SETUP='apt-get remove -y -qq unattended-upgrades >/dev/null 2>&1'
EXPECT='new UPD-0001 sev=high within fullscan'
FIXCHECK=''
CLEANUP='apt-get install -y -qq unattended-upgrades >/dev/null 2>&1'
EXPECT_OFF='resolved UPD-0001 within fullscan'
