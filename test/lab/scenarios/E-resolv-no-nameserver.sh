# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-resolv-no-nameserver
FAMILY=E
SETUP='rm -f /etc/resolv.conf && printf '"'"'# managed by config tool\n'"'"' > /etc/resolv.conf'
EXPECT='new DNS-0001 within 10'
CLEANUP='ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf'
EXPECT_OFF='resolved DNS-0001 within 10'
