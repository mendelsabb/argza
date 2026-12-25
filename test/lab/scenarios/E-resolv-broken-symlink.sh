# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-resolv-broken-symlink
FAMILY=E
SETUP='ln -sfn /run/gwl-nowhere/resolv.conf /etc/resolv.conf'
EXPECT='new DNS-0001 within 10'
FIXCHECK='auto resolv'
CLEANUP='ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf'
EXPECT_OFF='resolved DNS-0001 within 10'
