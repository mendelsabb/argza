# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-resolv-static-valid
FAMILY=E
SETUP='rm -f /etc/resolv.conf && printf '"'"'nameserver 1.1.1.1\n'"'"' > /etc/resolv.conf'
EXPECT='none 15'
CLEANUP='ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf'
EXPECT_OFF='none 10'
