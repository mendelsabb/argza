# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-container-log-growth-prediction
FAMILY=C
SETUP='docker run -d --name gwl-log python:3.12-slim python3 -c "import sys,time
l='"'"'x'"'"'*1000
while True:
 for i in range(1000): print(l)
 sys.stdout.flush(); time.sleep(1)" >/dev/null'
EXPECT='new DISK-0003 subject=^/$ within 480'
FIXCHECK=auto
CLEANUP=dk_rm
EXPECT_OFF='resolved DISK-0003 subject=^/$ within 420
tail 10'
NOTE='a chatty container writes ~60 MB/min of json-file logs for minutes (prediction needs 5 min of history)'
