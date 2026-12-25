# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-db-stopped
FAMILY=D
KIND=want
SETUP='stack stop db >/dev/null 2>&1'
EXPECT='new * within 30'
CLEANUP=stack_ok
EXPECT_OFF='allow resolved *
none 10'
NOTE='Postgres container stopped'
