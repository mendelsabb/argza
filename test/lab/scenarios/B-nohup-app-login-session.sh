# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=B-nohup-app-login-session
FAMILY=B
TIER=full
SETUP='lab_ssh '"'"''"'"' 0 '"'"'cd /home/labuser; PORT=8090 nohup python3 /opt/app/app.py </dev/null >/dev/null 2>&1 &'"'"''
EXPECT='new SVC-0002 within fullscan'
CLEANUP='pkill -u labuser -f app.py; force_full'
EXPECT_OFF='resolved SVC-0002 within 20'
NOTE='started over SSH with nohup: lives in a login session scope'
