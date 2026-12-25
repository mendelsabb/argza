# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-bind-all-on-8080
FAMILY=A
SETUP='app_dropin "Environment=BIND=0.0.0.0"'
EXPECT='none 20'
CLEANUP=app_reset
EXPECT_OFF='none 10'
NOTE='app on 0.0.0.0:8080 (a web port): nothing to say'
