# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=G-oom-global
FAMILY=G
SETUP='systemd-run -q --unit gwl-hog python3 -c '"'"'x=[]
while True: x.append(bytearray(64<<20))'"'"'; wait_for '"'"'! systemctl is-active -q gwl-hog'"'"' 60'
EXPECT='new|again MEM-0001 within 15'
CLEANUP='systemctl reset-failed gwl-hog 2>/dev/null; stack_ok'
EXPECT_OFF='none 10'
NOTE='a process eats all RAM (no swap, no limit) until the kernel OOM killer picks it'
