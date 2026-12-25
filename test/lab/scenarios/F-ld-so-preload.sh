# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=F-ld-so-preload
FAMILY=F
SETUP='echo /usr/lib/aarch64-linux-gnu/libc.so.6 > /etc/ld.so.preload'
EXPECT='new IOC-0003 within 10'
CLEANUP='rm -f /etc/ld.so.preload'
EXPECT_OFF='resolved IOC-0003 within 10'
