# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-uid0-account
FAMILY=E
SETUP='echo '"'"'gwlroot:x:0:0::/root:/bin/bash'"'"' >> /etc/passwd'
EXPECT='new USR-0001 sev=critical within 10
allow new USR-0003'
CLEANUP='sed -i '"'"'/^gwlroot:/d'"'"' /etc/passwd'
EXPECT_OFF='resolved USR-0001 within 10'
