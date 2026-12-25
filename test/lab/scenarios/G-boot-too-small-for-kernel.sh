# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-boot-too-small-for-kernel
FAMILY=G
TIER=full
SETUP='fill_to /boot 94'
EXPECT='new DISK-0005 within fullscan
new DISK-0001 subject=^/boot$ within 10'
PROBE='ls -la /boot | head; df -h /boot'
CLEANUP='unfill /boot; force_full'
EXPECT_OFF='resolved DISK-0005 within 20
resolved DISK-0001 subject=^/boot$ within 20'
NOTE='/boot is a separate 891 MB partition on this image'
