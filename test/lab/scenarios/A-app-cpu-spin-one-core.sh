# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-cpu-spin-one-core
FAMILY=A
SETUP='curl -s -m 3 '"'"'http://127.0.0.1:8080/spin=4'"'"' >/dev/null'
EXPECT='none 60'
CLEANUP=app_reset
EXPECT_OFF='none 10'
NOTE='Python threads share one core (GIL): one of 4 cores busy is not '"'"'choking'"'"''
