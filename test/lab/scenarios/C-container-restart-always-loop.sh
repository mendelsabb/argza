# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-container-restart-always-loop
FAMILY=C
KIND=want
SETUP='docker run -d --name gwl-c --restart always python:3.12-slim sh -c '"'"'sleep 1; exit 1'"'"' >/dev/null'
EXPECT='new * within 60
max 3 *
none 60'
CLEANUP=dk_rm
EXPECT_OFF='allow resolved *
none 10'
NOTE='restart: always crash loop'
