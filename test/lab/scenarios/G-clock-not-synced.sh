# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-clock-not-synced
FAMILY=G
TIER=full
SETUP='timedatectl set-ntp false; sleep 1; date -s '"'"'+2 seconds'"'"' >/dev/null'
EXPECT='new TIME-0001 within fullscan'
FIXCHECK=''
CLEANUP='timedatectl set-ntp true; wait_for '"'"'[ "$(timedatectl show -p NTPSynchronized --value)" = yes ]'"'"' 90; force_full'
EXPECT_OFF='resolved TIME-0001 within 30'
NOTE='NTP off and the clock stepped by hand (the kernel marks it unsynchronised)'
