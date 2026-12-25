# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-inodes-100
FAMILY=G
PRE='loopfs ino 64 2048'
SETUP='mkdir -p /srv/ino/f && cd /srv/ino/f && python3 -c "
i=0
while True:
  try: open('"'"'f%d'"'"'%i,'"'"'w'"'"').close(); i+=1
  except OSError: break
print(i,'"'"'files, then: no space left'"'"')"'
EXPECT='new DISK-0002 subject=^/srv/ino$ sev=high within 10'
CLEANUP='unloopfs ino'
EXPECT_OFF='resolved DISK-0002 subject=^/srv/ino$ within 15'
