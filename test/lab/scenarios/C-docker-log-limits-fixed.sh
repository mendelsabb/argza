# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-log-limits-fixed
FAMILY=C
SETUP='printf '"'"'{"log-opts": {"max-size": "10m", "max-file": "3"}}\n'"'"' > /etc/docker/daemon.json && systemctl restart docker'
EXPECT='resolved DOCK-0001 within 20'
CLEANUP='rm -f /etc/docker/daemon.json; systemctl restart docker; stack_ok'
EXPECT_OFF='new DOCK-0001 within 20'
NOTE='the owner follows DOCK-0001'"'"'s advice; then undoes it'
