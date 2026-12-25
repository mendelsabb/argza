# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-reboot-required
FAMILY=G
TIER=full
SETUP='echo '"'"'*** System restart required ***'"'"' > /run/reboot-required && echo linux-image-6.8.0-999-generic > /run/reboot-required.pkgs'
EXPECT='new UPD-0002 within fullscan'
FIXCHECK=''
CLEANUP='rm -f /run/reboot-required /run/reboot-required.pkgs; force_full'
EXPECT_OFF='resolved UPD-0002 within 20'
