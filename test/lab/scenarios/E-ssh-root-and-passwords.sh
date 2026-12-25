# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-ssh-root-and-passwords
FAMILY=E
SETUP='printf '"'"'PasswordAuthentication yes\nPermitRootLogin yes\n'"'"' > /etc/ssh/sshd_config.d/05-gwl.conf && systemctl reload ssh'
EXPECT='new SSH-0001 within 10
new SSH-0002 within 10'
CLEANUP='rm -f /etc/ssh/sshd_config.d/05-gwl.conf; systemctl reload ssh'
EXPECT_OFF='resolved SSH-0001 within 10
resolved SSH-0002 within 10'
