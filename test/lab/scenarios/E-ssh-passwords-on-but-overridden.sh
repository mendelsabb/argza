# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-ssh-passwords-on-but-overridden
FAMILY=E
SETUP='printf '"'"'PasswordAuthentication yes\n'"'"' > /etc/ssh/sshd_config.d/zz-gwl.conf && systemctl reload ssh'
EXPECT='none 15'
CLEANUP='rm -f /etc/ssh/sshd_config.d/zz-gwl.conf; systemctl reload ssh'
EXPECT_OFF='none 10'
NOTE='sshd uses the first value: 60-cloudimg-settings.conf already says no, so passwords stay off (check: sshd -T)'
