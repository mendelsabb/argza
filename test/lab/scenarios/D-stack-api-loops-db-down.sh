# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-api-loops-db-down
FAMILY=D
KIND=want
SETUP='stack stop db >/dev/null 2>&1; stack restart api >/dev/null 2>&1'
EXPECT='new * within 60
max 3 *
none 45'
CLEANUP='stack_ok; stack restart api >/dev/null 2>&1'
EXPECT_OFF='allow resolved *
none 10'
NOTE='api needs the db at start: it exits 2 and restart: unless-stopped loops it'
