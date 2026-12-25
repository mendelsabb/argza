# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-ssh-root-login-yes
FAMILY=E
SETUP='printf '"'"'PermitRootLogin yes\n'"'"' > /etc/ssh/sshd_config.d/05-gwl.conf && systemctl reload ssh'
EXPECT='new SSH-0002 within 10'
CLEANUP='rm -f /etc/ssh/sshd_config.d/05-gwl.conf; systemctl reload ssh'
EXPECT_OFF='resolved SSH-0002 within 10'
NOTE='root login allowed (passwords are still off for everyone)'
