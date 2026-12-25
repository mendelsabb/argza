# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-sudoers-nopasswd
FAMILY=E
SETUP='echo '"'"'labuser ALL=(ALL) NOPASSWD:ALL'"'"' > /etc/sudoers.d/gwl-labuser && chmod 440 /etc/sudoers.d/gwl-labuser'
EXPECT='new USR-0002 within 15'
PROBE='watcher_has USR-0002; scan_has USR-0002'
CLEANUP='rm -f /etc/sudoers.d/gwl-labuser'
EXPECT_OFF='allow resolved USR-0002
none 10'
