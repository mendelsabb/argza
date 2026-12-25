# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-log-fills-disk
FAMILY=A
PRE='fill_to / 79'
SETUP='curl -s -m 120 '"'"'http://127.0.0.1:8080/logmb=700'"'"' >/dev/null'
EXPECT='new DISK-0001 subject=^/$ sev=medium within 15'
FIXCHECK='auto /var|app'
CLEANUP='truncate -s 0 /var/log/app/app.log; unfill /'
EXPECT_OFF='resolved DISK-0001 subject=^/$ within 15'
NOTE='disk at 79%, then the app writes 700 MB of real log lines'
