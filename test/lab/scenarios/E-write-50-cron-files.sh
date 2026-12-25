# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-write-50-cron-files
FAMILY=E
SETUP='for i in $(seq 1 50); do echo "0 4 * * * root /bin/true $i" > /etc/cron.d/gwl-$i; done'
EXPECT='none 30'
CLEANUP='rm -f /etc/cron.d/gwl-*'
EXPECT_OFF='none 15'
