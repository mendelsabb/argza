# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-mustrun-docker-stopped
FAMILY=E
SETUP='systemctl stop docker.socket docker'
EXPECT='new SVC-0001 subject=^docker.service$ sev=critical within 10'
FIXCHECK='auto docker'
CLEANUP='systemctl start docker; stack_ok'
EXPECT_OFF='resolved SVC-0001 subject=^docker.service$ within 15'
