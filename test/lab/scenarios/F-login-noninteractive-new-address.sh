# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-noninteractive-new-address
FAMILY=F
KIND=want
PRE='sed -i '"'"'/10.77.0.6/d'"'"' /var/lib/argza/known-logins'
SETUP='TARGET=10.77.0.6 lab_ssh 10.77.0.6 0 '"'"'id; sleep 4'"'"' >/dev/null 2>&1'
EXPECT='new AUTH-0001 subject=10.77.0.6 within 15'
NOTE='ssh host command (no tty), the way Ansible and scripts log in'
