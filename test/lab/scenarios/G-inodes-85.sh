# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-inodes-85
FAMILY=G
PRE='loopfs ino 64 2048'
SETUP='mkdir -p /srv/ino/f && cd /srv/ino/f && python3 -c "
import os
s=os.statvfs('"'"'.'"'"')
n=int(s.f_files*0.86)-(s.f_files-s.f_ffree)
for i in range(n): open('"'"'f%d'"'"'%i,'"'"'w'"'"').close()"'
EXPECT='new DISK-0002 subject=^/srv/ino$ sev=medium within 10'
FIXCHECK='auto /srv/ino'
CLEANUP='unloopfs ino'
EXPECT_OFF='resolved DISK-0002 subject=^/srv/ino$ within 15'
