# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-docker-group-add
FAMILY=E
SETUP='usermod -aG docker labuser'
EXPECT='new DOCK-0002 within 10'
CLEANUP='gpasswd -d labuser docker >/dev/null'
EXPECT_OFF='resolved DOCK-0002 within 10'
