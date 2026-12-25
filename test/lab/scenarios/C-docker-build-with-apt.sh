# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-docker-build-with-apt
FAMILY=C
SETUP='mkdir -p /opt/gwlbuild && printf '"'"'FROM python:3.12-slim\nRUN apt-get update && apt-get install -y --no-install-recommends curl procps && rm -rf /var/lib/apt/lists/*\n'"'"' > /opt/gwlbuild/Dockerfile
(docker build -q --no-cache -t gwlbuild /opt/gwlbuild >/dev/null 2>&1 &)
sleep 12; { echo "apt running inside the build: $(pgrep -a '"'"'apt-get|apt|dpkg'"'"' | head -3 | tr '"'"'\n'"'"' '"'"';'"'"')"; scan_has DISK-0003; } > /var/lib/gwlab/probe-build.txt
wait_for '"'"'! pgrep -f "docker build"'"'"' 300'
EXPECT='none 45'
PROBE='cat /var/lib/gwlab/probe-build.txt'
CLEANUP='docker rmi -f gwlbuild >/dev/null 2>&1; docker builder prune -af >/dev/null 2>&1; rm -rf /opt/gwlbuild'
EXPECT_OFF='none 10'
NOTE='docker build that runs apt-get: disk burst, apt visible in /proc from the host'
