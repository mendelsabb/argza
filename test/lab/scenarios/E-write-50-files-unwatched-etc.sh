# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-write-50-files-unwatched-etc
FAMILY=E
SETUP='mkdir -p /etc/gwlconf && for i in $(seq 1 50); do echo "k=$i" > /etc/gwlconf/app$i.conf; done'
EXPECT='none 20'
CLEANUP='rm -rf /etc/gwlconf'
EXPECT_OFF='none 10'
