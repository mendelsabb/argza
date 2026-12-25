# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-data-disk-readonly
FAMILY=G
PRE='loopfs ro 64'
SETUP='mount -o remount,ro /srv/ro'
EXPECT='new SYS-0001 sev=critical within 10'
CLEANUP='mount -o remount,rw /srv/ro; unloopfs ro'
EXPECT_OFF='resolved SYS-0001 within 15'
