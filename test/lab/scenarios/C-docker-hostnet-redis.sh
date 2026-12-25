# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-hostnet-redis
FAMILY=C
SETUP='docker run -d --name gwl-c --network host redis:7 >/dev/null'
EXPECT='new NET-0001 subject=^6379$ sev=critical within 15
allow new NET-0004'
CLEANUP=dk_rm
EXPECT_OFF='resolved NET-0001 subject=^6379$ within 15
allow resolved NET-0004'
NOTE='redis:7 with --network host'
