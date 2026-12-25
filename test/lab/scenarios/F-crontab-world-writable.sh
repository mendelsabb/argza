# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-crontab-world-writable
FAMILY=F
SETUP='chmod 666 /etc/crontab'
EXPECT='new FS-0003 within 10'
CLEANUP='chmod 644 /etc/crontab'
EXPECT_OFF='resolved FS-0003 within 10'
