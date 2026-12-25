# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=Z-canary-noise
FAMILY=Z
CANARY=1
SETUP='listen 3306 0.0.0.0'
EXPECT='none 15'
CLEANUP=unlisten
EXPECT_OFF='allow resolved NET-0001
none 10'
NOTE='an exposed MySQL port with '"'"'expect nothing'"'"': must score NOISE'
