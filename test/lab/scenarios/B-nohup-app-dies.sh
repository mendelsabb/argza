# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=B-nohup-app-dies
FAMILY=B
KIND=want
PRE='lab_ssh '"'"''"'"' 0 '"'"'cd /home/labuser; PORT=8093 nohup python3 /opt/app/app.py </dev/null >/dev/null 2>&1 &'"'"''
SETUP='pkill -9 -u labuser -f app.py'
EXPECT='new * within 30
allow resolved SVC-0002'
CLEANUP=force_full
EXPECT_OFF='allow resolved SVC-0002
none 10'
NOTE='the only copy of the app, started by hand, is killed'
