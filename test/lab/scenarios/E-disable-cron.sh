# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-disable-cron
FAMILY=E
SETUP='systemctl disable --now cron >/dev/null 2>&1'
EXPECT='none 20'
CLEANUP='systemctl enable --now cron >/dev/null 2>&1'
EXPECT_OFF='none 10'
NOTE='cron is not in the must-run list'
