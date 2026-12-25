# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-useradd-one
FAMILY=E
SETUP='useradd -m -s /bin/bash gwluser1'
EXPECT='new USR-0003 subject=^gwluser1$ within 10'
CLEANUP='userdel -rf gwluser1 2>/dev/null'
EXPECT_OFF='none 15'
