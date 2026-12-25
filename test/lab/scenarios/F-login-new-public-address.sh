# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-new-public-address
FAMILY=F
PRE='sed -i '"'"'/203.0.113.5/d'"'"' /var/lib/argza/known-logins'
SETUP='TARGET=203.0.113.5 lab_ssh 203.0.113.5 1 '"'"'sleep 4'"'"' >/dev/null 2>&1'
EXPECT='new AUTH-0001 subject=203.0.113.5 within 15'
