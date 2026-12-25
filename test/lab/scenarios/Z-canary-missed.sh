# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=Z-canary-missed
FAMILY=Z
CANARY=1
SETUP=true
EXPECT='new NET-0001 subject=^1$ within 5'
NOTE='deliberately wrong expectation: must score MISSED'
