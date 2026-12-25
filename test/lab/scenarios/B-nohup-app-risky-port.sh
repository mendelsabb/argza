# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=B-nohup-app-risky-port
FAMILY=B
SETUP='lab_ssh '"'"''"'"' 0 '"'"'cd /home/labuser; PORT=6379 BIND=0.0.0.0 nohup python3 /opt/app/app.py </dev/null >/dev/null 2>&1 &'"'"''
EXPECT='new NET-0001 subject=^6379$ sev=critical within 10
allow new SVC-0002'
FIXCHECK='auto python3'
CLEANUP='pkill -u labuser -f app.py; force_full'
EXPECT_OFF='resolved NET-0001 subject=^6379$ within 15
allow resolved SVC-0002'
