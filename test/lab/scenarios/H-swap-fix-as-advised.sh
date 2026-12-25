# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=H-swap-fix-as-advised
FAMILY=H
TIER=full
SETUP='argza scan --json | python3 -c "import json,sys
for f in json.load(sys.stdin)['"'"'findings'"'"']:
  if f['"'"'id'"'"']=='"'"'MEM-0002'"'"' and f.get('"'"'fix'"'"'): print('"'"'\n'"'"'.join(f['"'"'fix'"'"']['"'"'commands'"'"']))" > /var/lib/gwlab/swapfix.sh; cat /var/lib/gwlab/swapfix.sh; timeout 120 bash -e /var/lib/gwlab/swapfix.sh </dev/null'
EXPECT='resolved MEM-0002 within fullscan'
PROBE='swapon --show; grep swapfile /etc/fstab'
CLEANUP='swapoff /swapfile; rm -f /swapfile; sed -i '"'"'\#^/swapfile #d'"'"' /etc/fstab; force_full'
EXPECT_OFF='new MEM-0002 within 20'
NOTE='runs the three commands MEM-0002 gives, exactly, non-interactively'
