# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-apt-install-redis-server
FAMILY=E
SETUP='apt-get install -y -qq redis-server >/dev/null 2>&1'
EXPECT='none 45'
CLEANUP='apt-get purge -y -qq redis-server redis-tools >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1'
EXPECT_OFF='none 30'
NOTE='Ubuntu'"'"'s redis-server listens on 127.0.0.1 by default'
