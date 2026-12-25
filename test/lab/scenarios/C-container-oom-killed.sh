# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=C-container-oom-killed
FAMILY=C
SETUP='docker run -d --name gwl-c --memory 64m --memory-swap 64m python:3.12-slim python3 -c '"'"'x=[]
while True: x.append(bytearray(8<<20))'"'"' >/dev/null'
EXPECT='new|again MEM-0001 within 20'
FIXCHECK=auto
CLEANUP=dk_rm
EXPECT_OFF='none 10'
NOTE='mem_limit 64m container is OOM-killed'
