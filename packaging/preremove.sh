#!/bin/sh
# argza package: before removal (shared by .deb and .rpm). On an upgrade it does nothing (rpm runs the
# old package's preremove after the new postinstall, so stopping here would kill the upgraded service).
set -e
case "$1" in
  remove|0) ;;           # deb: remove; rpm: 0 = erase
  *) exit 0 ;;           # deb: upgrade/deconfigure/failed-upgrade; rpm: 1 = upgrade
esac
if [ -d /run/systemd/system ]; then
  systemctl disable --now argza >/dev/null 2>&1 || true
else
  systemctl disable argza >/dev/null 2>&1 || rm -f /etc/systemd/system/multi-user.target.wants/argza.service
fi
# the --deep drop-in is argza's own file; /etc/argza (your alert settings) is always kept
rm -f /etc/systemd/system/argza.service.d/deep.conf
rmdir /etc/systemd/system/argza.service.d 2>/dev/null || true
exit 0
