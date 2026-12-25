# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-disk-filling-steadily
FAMILY=G
PRE='loopfs grow 600'
SETUP='systemd-run -q --unit gwl-grow bash -c '"'"'i=0; while :; do head -c 10M /dev/urandom > /srv/grow/f$i; i=$((i+1)); sleep 30; done'"'"''
EXPECT='new DISK-0003 subject=^/srv/grow$ within 420'
FIXCHECK='auto /srv/grow'
CLEANUP='systemctl stop gwl-grow; unloopfs grow'
EXPECT_OFF='resolved DISK-0003 subject=^/srv/grow$ within 20
allow resolved *'
NOTE='a 600 MB data disk grows 20 MB/min (about 25 minutes to full)'
