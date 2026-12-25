# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-deploy-build
FAMILY=D
SETUP='echo "# deploy $(date +%s)" >> /opt/stack/api/app.py && cd /opt/stack && docker compose up -d --build >/dev/null 2>&1'
EXPECT='none 60'
NOTE='routine deploy: rebuild api image, recreate api and worker'
