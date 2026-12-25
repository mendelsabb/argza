#!/bin/bash
# argza scenario lab, driven from the Mac. Everything runs inside the named Lima VM.
#   test/lab/lab.sh <vm> provision        install Docker, the app, the stack, the receiver and argza
#   test/lab/lab.sh <vm> run [filter]     run the scenarios (filter = regex on scenario file names)
#   test/lab/lab.sh <vm> status           progress of a running scenario run
#   test/lab/lab.sh <vm> soak [minutes]   normal operations for N minutes (default 130), incl. one reboot
#   test/lab/lab.sh <vm> mcp              MCP / prompt-injection probe
#   test/lab/lab.sh <vm> fetch            copy results back to test/lab/
# The VM must be a throwaway test VM. Never point this at a server you care about.
set -euo pipefail
VM=${1:?usage: lab.sh <vm> <provision|run|status|soak|mcp|fetch>}; CMD=${2:-help}; shift 2 || true
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${ARGZA_BIN:-$HERE/bin/argza-arm64}; [ -f "$BIN" ] || BIN=$HERE/../../dist/argza-arm64
sh() { limactl shell --workdir / "$VM" -- sudo bash -c "$1"; }
sync() { # copy the harness into the VM (the Mac home is mounted read-only in Lima VMs)
  sh "rm -rf /opt/gwlab.new && mkdir -p /opt/gwlab.new && cp -r '$HERE'/vm '$HERE'/app '$HERE'/stack '$HERE'/scenarios '$HERE'/generators /opt/gwlab.new/ &&
      rm -rf /opt/gwlab.old && { [ -d /opt/gwlab ] && mv /opt/gwlab /opt/gwlab.old || true; } && mv /opt/gwlab.new /opt/gwlab &&
      mkdir -p /var/lib/gwlab && [ -d /opt/gwlab.old/state ] && mv /opt/gwlab.old/state /opt/gwlab/ || true"
  sh "cp '$BIN' /opt/gwlab/argza && chmod 755 /opt/gwlab/argza"
}
case "$CMD" in
  provision) sync; sh "bash /opt/gwlab/vm/provision.sh /opt/gwlab/argza ${HOOKLOG:-/run/gwlab/hooks.log}" ;;
  run) sync
       sh "bash /opt/gwlab/generators/gen.sh /opt/gwlab/scenarios && systemctl reset-failed gwlab-run 2>/dev/null; \
           systemd-run --unit gwlab-run --property=KillMode=control-group -E LAB_FILTER='${1:-}' python3 /opt/gwlab/vm/runner.py"
       echo "started; follow with: $0 $VM status" ;;
  status) sh "tail -n ${1:-15} /var/lib/gwlab/run.log; systemctl is-active gwlab-run || true" ;;
  soak) sync; sh "systemctl reset-failed gwlab-soak 2>/dev/null; cp /opt/gwlab/vm/gwlab-soak.service /etc/systemd/system/ && \
           echo ${1:-130} > /var/lib/gwlab/soak.minutes && systemctl daemon-reload && systemctl enable --now gwlab-soak" ;;
  mcp) sync; sh "python3 /opt/gwlab/vm/mcp_probe.py" ;;
  fetch) mkdir -p "$HERE/out/$VM"; limactl copy -r "$VM:/var/lib/gwlab/." "$HERE/out/$VM/" ;;
  *) sed -n 2,9p "$0"; exit 64 ;;
esac
