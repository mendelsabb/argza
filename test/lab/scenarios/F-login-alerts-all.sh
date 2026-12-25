# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-login-alerts-all
FAMILY=F
PRE='sed -i '"'"'s/^login_alerts = .*/login_alerts = all/'"'"' /etc/argza/profile.conf; lab_ssh '"'"''"'"' 1 '"'"'sleep 3'"'"' >/dev/null 2>&1; sleep 5'
SETUP='lab_ssh '"'"''"'"' 1 '"'"'sleep 4'"'"' >/dev/null 2>&1'
EXPECT='new AUTH-0001 subject=127.0.0.1 within 15'
CLEANUP='sed -i '"'"'s/^login_alerts = .*/login_alerts = new/'"'"' /etc/argza/profile.conf'
NOTE='login_alerts = all: every login'
