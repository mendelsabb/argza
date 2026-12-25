# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-redis-port-loopback
FAMILY=D
SETUP='printf '"'"'services:\n  redis:\n    ports: ["127.0.0.1:6379:6379"]\n'"'"' > /opt/stack/compose.override.yaml && cd /opt/stack && docker compose up -d >/dev/null 2>&1'
EXPECT='none 30'
CLEANUP='rm -f /opt/stack/compose.override.yaml; cd /opt/stack && docker compose up -d --remove-orphans >/dev/null 2>&1; stack_ok'
EXPECT_OFF='none 10'
