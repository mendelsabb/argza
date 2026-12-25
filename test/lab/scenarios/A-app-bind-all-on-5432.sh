# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-bind-all-on-5432
FAMILY=A
SETUP='app_dropin "Environment=PORT=5432 BIND=0.0.0.0"'
EXPECT='new NET-0001 subject=^5432$ sev=critical within 10'
FIXCHECK='auto python3'
CLEANUP=app_reset
EXPECT_OFF='resolved NET-0001 subject=^5432$ within 15'
NOTE='a deploy moves the app to 0.0.0.0:5432 (a database port); the restart itself must not alert'
