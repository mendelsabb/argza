# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-apt-inside-container
FAMILY=C
SETUP='docker run -d --name gwl-apt python:3.12-slim sleep 600 >/dev/null
(docker exec gwl-apt sh -c '"'"'apt-get update -qq && apt-get install -y -qq vim >/dev/null'"'"' &)
sleep 8; { echo "apt in container: $(pgrep -a '"'"'apt-get|dpkg|http'"'"' | head -3 | tr '"'"'\n'"'"' '"'"';'"'"')"; scan_has DISK-0003; } > /var/lib/gwlab/probe-apt.txt
wait_for '"'"'! pgrep -f "apt-get install"'"'"' 240'
EXPECT='none 30'
PROBE='cat /var/lib/gwlab/probe-apt.txt'
CLEANUP=dk_rm
EXPECT_OFF='none 10'
NOTE='apt-get install inside a running container'
