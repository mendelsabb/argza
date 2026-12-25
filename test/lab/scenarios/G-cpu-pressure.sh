# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-cpu-pressure
FAMILY=G
SETUP='spin 12'
EXPECT='new PERF-0001 within 75'
FIXCHECK=auto
CLEANUP='systemctl stop gwl-spin'
EXPECT_OFF='resolved PERF-0001 within 150'
NOTE='12 busy loops on 4 vCPUs'
