# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-apt-install-rpcbind
FAMILY=E
SETUP='apt-get install -y -qq rpcbind >/dev/null 2>&1'
EXPECT='new NET-0001 subject=^111$ sev=high within 30'
FIXCHECK=auto
CLEANUP='apt-get purge -y -qq rpcbind >/dev/null 2>&1'
EXPECT_OFF='resolved NET-0001 subject=^111$ within 30
allow resolved *
allow new UPD-0002'
