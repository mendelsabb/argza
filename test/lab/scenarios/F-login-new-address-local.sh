# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-new-address-local
FAMILY=F
PRE=forget_logins
SETUP='lab_ssh '"'"''"'"' 1 '"'"'sleep 4'"'"' >/dev/null 2>&1'
EXPECT='new AUTH-0001 subject=127.0.0.1 within 15'
EXPECT_OFF='none 10'
NOTE='interactive SSH (a tty) from 127.0.0.1, first time'
