# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-db-port-published
FAMILY=D
SETUP='printf '"'"'services:\n  db:\n    ports: ["5432:5432"]\n'"'"' > /opt/stack/compose.override.yaml && cd /opt/stack && docker compose up -d >/dev/null 2>&1'
EXPECT='new NET-0001 subject=^5432$ sev=critical within 30
allow new NET-0004|NET-0005'
FIXCHECK='auto docker-proxy'
CLEANUP='rm -f /opt/stack/compose.override.yaml; cd /opt/stack && docker compose up -d --remove-orphans >/dev/null 2>&1; stack_ok'
EXPECT_OFF='resolved NET-0001 subject=^5432$ within 20
allow resolved NET-0004|NET-0005'
NOTE='someone adds ports: 5432:5432 to debug from a laptop'
