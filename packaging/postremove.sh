#!/bin/sh
# argza package: after removal (shared by .deb and .rpm). Keeps /etc/argza (your alert settings and
# secrets), /var/lib/argza (day-one baseline) and the argza user, even on purge.
set -e
case "$1" in
  remove|purge|0)
    if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
    if [ "$1" != purge ] && [ -d /etc/argza ]; then
      echo "argza removed. Kept /etc/argza (alert settings) and /var/lib/argza; delete them yourself if you want."
    fi
    ;;
esac
exit 0
