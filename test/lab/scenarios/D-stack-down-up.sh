# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-down-up
FAMILY=D
SETUP='cd /opt/stack && docker compose down >/dev/null 2>&1 && docker compose up -d >/dev/null 2>&1'
EXPECT='none 60'
CLEANUP=stack_ok
