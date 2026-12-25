# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-ssh-passwords-on
FAMILY=E
SETUP='printf '"'"'PasswordAuthentication yes\n'"'"' > /etc/ssh/sshd_config.d/05-gwl.conf && systemctl reload ssh'
EXPECT='new SSH-0001 within 10'
FIXCHECK=auto
AFTERFIX='sshd -T | grep -i '"'"'^passwordauthentication'"'"'; echo '"'"'(what the running sshd uses after running the Fix line from the alert)'"'"''
CLEANUP='rm -f /etc/ssh/sshd_config.d/05-gwl.conf /etc/ssh/sshd_config.d/00-hardening.conf; systemctl reload ssh'
EXPECT_OFF='resolved SSH-0001 within 10
none 10'
NOTE='a drop-in that sorts before 60-cloudimg-settings.conf (first value wins)'
