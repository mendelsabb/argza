# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=A-app-deploy-new-env
FAMILY=A
SETUP='app_dropin "Environment=GWL_VERSION=2"'
EXPECT='none 20'
CLEANUP=app_reset
EXPECT_OFF='none 10'
NOTE='a deploy: new env, daemon-reload, restart'
