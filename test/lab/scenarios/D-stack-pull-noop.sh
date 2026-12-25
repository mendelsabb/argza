# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-pull-noop
FAMILY=D
SETUP='stack pull -q >/dev/null 2>&1'
EXPECT='none 30'
