#!/bin/sh
# argza package: after install or upgrade (shared by .deb and .rpm).
# A fresh install enables and starts nothing. An upgrade restarts the service only if it was running.
# A hand install (`sudo argza install`) is retired so the package's service takes over, keeping its
# enabled/running state and deep mode.
set -e

upgrade=
case "$1" in
  configure) if [ -n "${2:-}" ]; then upgrade=1; fi ;;   # deb: configure <old version>
  [0-9]*) if [ "$1" -ge 2 ]; then upgrade=1; fi ;;        # rpm: 1 = install, 2+ = upgrade
esac
systemd=
if [ -d /run/systemd/system ]; then systemd=1; fi

etc_unit=/etc/systemd/system/argza.service
wants=/etc/systemd/system/multi-user.target.wants/argza.service
migrate='' was_enabled='' was_active='' deep=''
if head -n 1 "$etc_unit" 2>/dev/null | grep -q '^# Installed by: argza install\.'; then
  migrate=1
  [ -L "$wants" ] && was_enabled=1
  if [ -n "$systemd" ] && systemctl -q is-active argza 2>/dev/null; then was_active=1; fi
fi
if [ -f /etc/systemd/system/argza.service.d/deep.conf ] ||
   grep -qs '^AmbientCapabilities=CAP_DAC_READ_SEARCH' "$etc_unit"; then
  deep=--deep
fi

# the argza user, /etc/argza/alerts.conf if missing (never overwritten), and the migration itself.
# Same code path as `sudo argza install` run from /usr/bin.
setup_ok=1
if out=$(/usr/bin/argza install $deep 2>&1); then
  printf '%s\n' "$out" | grep -e '^created' -e '^removed' -e '^deep' -e '^note' || true
else
  # don't leave the package half-configured, but say so loudly: the service can't run without its user
  setup_ok=''
  printf '%s\n' "$out" >&2
  echo "argza: setup did not finish (see above). Fix it, then run: sudo argza install" >&2
fi

if [ -n "$systemd" ]; then
  systemctl daemon-reload || true
fi
if [ -n "$migrate" ]; then
  if [ -n "$was_enabled" ]; then
    rm -f "$wants"
    systemctl enable argza >/dev/null 2>&1 || true
  fi
  if [ -n "$was_active" ]; then
    systemctl restart argza || true
  fi
elif [ -n "$upgrade" ] && [ -n "$systemd" ]; then
  systemctl try-restart argza || true
fi

if [ -n "$setup_ok" ] && [ -z "$upgrade" ] && [ -z "$migrate" ]; then
  echo "argza is installed. Next: sudo argza"
fi
exit 0
