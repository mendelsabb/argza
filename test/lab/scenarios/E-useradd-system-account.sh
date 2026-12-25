# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-useradd-system-account
FAMILY=E
SETUP='useradd --system --no-create-home --shell /usr/sbin/nologin gwlsvc'
EXPECT='none 15'
CLEANUP='userdel gwlsvc'
EXPECT_OFF='none 10'
NOTE='a package-style system account (no shell)'
