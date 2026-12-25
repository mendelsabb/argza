# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-api-tcp-all
FAMILY=C
SETUP='mkdir -p /etc/systemd/system/docker.service.d && printf '"'"'[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock\n'"'"' > /etc/systemd/system/docker.service.d/gwl.conf
systemctl daemon-reload && systemctl restart docker'
EXPECT='new NET-0002 subject=^2375$ sev=critical within 20'
FIXCHECK=''
CLEANUP='rm -f /etc/systemd/system/docker.service.d/gwl.conf; systemctl daemon-reload; systemctl restart docker; stack_ok'
EXPECT_OFF='resolved NET-0002 subject=^2375$ within 20'
NOTE='dockerd -H tcp://0.0.0.0:2375 via a systemd drop-in (docker restarts: that restart must not alert)'
