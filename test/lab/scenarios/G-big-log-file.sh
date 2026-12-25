# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-big-log-file
FAMILY=G
TIER=full
SETUP='fallocate -l 1200M /var/log/app/gwl-huge.log'
EXPECT='new LOG-0001 within fullscan'
CLEANUP='rm -f /var/log/app/gwl-huge.log; force_full'
EXPECT_OFF='resolved LOG-0001 within 20'
