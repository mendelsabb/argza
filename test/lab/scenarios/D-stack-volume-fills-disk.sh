# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-volume-fills-disk
FAMILY=D
SETUP='fill_to / 83 $(docker volume inspect -f '"'"'{{.Mountpoint}}'"'"' stack_dbdata)/gwl-fill.bin'
EXPECT='new DISK-0001 subject=^/$ sev=medium within 10'
FIXCHECK=auto
CLEANUP='rm -f $(docker volume inspect -f '"'"'{{.Mountpoint}}'"'"' stack_dbdata)/gwl-fill.bin'
EXPECT_OFF='resolved DISK-0001 subject=^/$ within 15'
NOTE='the Postgres volume grows until / is 83% full'
