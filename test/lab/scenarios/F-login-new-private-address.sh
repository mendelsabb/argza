# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-new-private-address
FAMILY=F
PRE='sed -i '"'"'/10.77.0.5/d'"'"' /var/lib/argza/known-logins'
SETUP='TARGET=10.77.0.5 lab_ssh 10.77.0.5 1 '"'"'sleep 4'"'"' >/dev/null 2>&1'
EXPECT='new AUTH-0001 subject=10.77.0.5 within 15'
