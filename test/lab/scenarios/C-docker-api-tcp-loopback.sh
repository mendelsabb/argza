# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-api-tcp-loopback
FAMILY=C
SETUP='mkdir -p /etc/systemd/system/docker.service.d && printf '"'"'[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2375 --containerd=/run/containerd/containerd.sock\n'"'"' > /etc/systemd/system/docker.service.d/gwl.conf
systemctl daemon-reload && systemctl restart docker'
EXPECT='none 20'
CLEANUP='rm -f /etc/systemd/system/docker.service.d/gwl.conf; systemctl daemon-reload; systemctl restart docker; stack_ok'
EXPECT_OFF='none 15'
