# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-restart-routine
FAMILY=A
SETUP='systemctl restart app; sleep 2; systemctl restart app; sleep 2; systemctl restart app'
EXPECT='none 20'
NOTE='three routine restarts of a must-run service'
