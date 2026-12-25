# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-pull-big-image
FAMILY=C
SETUP='docker pull -q python:3.12 >/dev/null'
EXPECT='none 45'
CLEANUP='docker rmi python:3.12 >/dev/null 2>&1'
EXPECT_OFF='none 15'
NOTE='~1 GB image pulled'
