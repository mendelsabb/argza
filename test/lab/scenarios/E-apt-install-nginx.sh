# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-apt-install-nginx
FAMILY=E
SETUP='apt-get install -y -qq nginx >/dev/null 2>&1'
EXPECT='none 45'
CLEANUP='apt-get purge -y -qq nginx nginx-common >/dev/null 2>&1; apt-get autoremove -y -qq >/dev/null 2>&1'
EXPECT_OFF='none 30'
