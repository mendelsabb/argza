# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=D-stack-worker-crashloop
FAMILY=D
KIND=want
SETUP='printf '"'"'services:\n  worker:\n    environment: { EXIT_AFTER: "1", EVERY: "1" }\n'"'"' > /opt/stack/compose.override.yaml && cd /opt/stack && docker compose up -d >/dev/null 2>&1'
EXPECT='new * within 60
max 3 *
none 45'
CLEANUP='rm -f /opt/stack/compose.override.yaml; cd /opt/stack && docker compose up -d --remove-orphans >/dev/null 2>&1; stack_ok'
EXPECT_OFF='allow resolved *
none 10'
