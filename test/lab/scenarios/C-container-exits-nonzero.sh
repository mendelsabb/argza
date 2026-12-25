# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-container-exits-nonzero
FAMILY=C
KIND=want
SETUP='docker run -d --name gwl-c python:3.12-slim sh -c '"'"'sleep 3; exit 1'"'"' >/dev/null'
EXPECT='new * within 30'
CLEANUP=dk_rm
EXPECT_OFF='none 10'
NOTE='a container (restart: no) dies with exit code 1'
