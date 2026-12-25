# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=B-nohup-app-from-tmp
FAMILY=B
SETUP='cp /usr/bin/python3 /tmp/gwl-py && chmod 755 /tmp/gwl-py && lab_ssh '"'"''"'"' 0 '"'"'cd /home/labuser; PORT=8092 nohup /tmp/gwl-py /opt/app/app.py </dev/null >/dev/null 2>&1 &'"'"''
EXPECT='new IOC-0001 sev=high within 30
allow new SVC-0002'
CLEANUP='pkill -u labuser -f app.py; rm -f /tmp/gwl-py; force_full'
EXPECT_OFF='resolved IOC-0001 within 45
allow resolved SVC-0002'
NOTE='an interpreter copied to /tmp and run from there'
