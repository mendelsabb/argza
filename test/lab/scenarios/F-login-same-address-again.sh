# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-same-address-again
FAMILY=F
PRE='forget_logins; lab_ssh '"'"''"'"' 1 '"'"'sleep 4'"'"' >/dev/null 2>&1; sleep 4'
SETUP='lab_ssh '"'"''"'"' 1 '"'"'sleep 4'"'"' >/dev/null 2>&1'
EXPECT='none 20'
