# argza

**Finds what is most likely to hurt your Linux server, tells you in plain words with the exact fix, and keeps
watching: you get an alert within seconds when something changes.**

```
$ argza scan
1. [CRITICAL] Database or cache reachable from the network  (NET-0001)
   Redis port 6379 listens on all interfaces (0.0.0.0)
   Why: Bots scan the whole internet for open Redis ports within hours ...
   Fix: ...
```

**How it's different.** argza is not a dashboard, a SIEM, or a blocker. Unlike Lynis (a one-off hardening
audit you read and act on yourself), it keeps watching and hands you the exact fix. Unlike Datadog, Zabbix
or Netdata (metrics and graphs you have to watch), it stays quiet and alerts you once, with the command to
fix it — no dashboard to babysit. Unlike fail2ban (which bans IPs), it never blocks anything: it tells you,
and changes config only after you say yes. Unlike Wazuh or OSSEC (a server, agents and rulesets to run),
it's a single static binary with no server and no account. It complements any of them — run it alongside.

## Install
```
curl -fsSL https://argza.com/install | sh
sudo argza
```
That's it. The menu scans the server, asks a few questions so the checks fit it, and option 4 keeps it
watching 24/7 with alerts to your phone (ntfy), Slack, Discord, Telegram or any webhook.

Ubuntu, Debian, RHEL, Rocky, Alma, Fedora and Amazon Linux, on amd64 and arm64.

**Rather not pipe a script into a shell?** You don't have to:
- **Read it first:** `curl -fsSL https://argza.com/install -o install.sh && less install.sh && sh install.sh`.
- **Install from signed packages:** the `.deb`/`.rpm` and their SHA-256 checksums are on the
  [releases page](https://github.com/mendelsabb/argza/releases/latest) — download, verify, `apt`/`dnf install`.
The script itself only adds argza's **signed** apt/dnf repository (it refuses any key that doesn't match the
fingerprint pinned inside the released script), so from then on your package manager verifies every update.

**What the installer does:** on Ubuntu/Debian it adds a signed apt repository, on RHEL-family systems a signed
dnf repository, so updates come with `apt upgrade` / `dnf upgrade`. It trusts only the signing key whose
fingerprint is pinned inside the released script (see [SECURITY.md](SECURITY.md)). Elsewhere it downloads the
static binary and checks its SHA-256. Nothing is enabled or started by installing, and nothing leaves the
server until you choose where alerts go.

Remove it any time with `sudo argza uninstall` (add `--purge` to delete its settings and history too).

## What it checks (56 checks)
- **Things that take servers down:** full disks and inodes, **a disk that will be full in N minutes at the current
  rate** (before any % alarm), **deleted files still holding space** (with the exact service to restart), a small
  `/boot` that will break the next kernel update, **failed services, crash loops, and the services you said must
  always run**, Docker logs with no limit, logs eating the disk, OOM kills, no swap, a disk remounted read-only,
  disk errors recorded by the filesystem, degraded RAID, broken DNS, unsynced clock, TLS certificates about to
  expire (Let's Encrypt stopped reminder emails in June 2025), databases with no backups.
- **Containers (deep mode):** a container that **crashed** (exit code in words, OOM named), **keeps restarting**,
  was **left down after `systemctl restart docker`**, or was **stopped by someone**, with its compose project and
  service. Read from Docker's state files, never the Docker socket (which would make argza root-equivalent).
- **Team rules:** one file, `/etc/argza/rules.conf` (`sudo argza rules init production`), says what every
  server of a group must look like: open ports, who may log in, SSH, sudo, firewall, updates, backups, disk.
  Accepted exceptions need a reason and an end date. `managed = /etc/nginx/` reports hand edits to files only
  config management should touch (a stamp per file, never the contents); changes by the `managed_by` account
  (real Ansible runs included) are expected; `change_window = Sun-Thu 09:00-17:00` flags changes outside it.
  In deep mode the alert names the sudo command (passwords masked), e.g. "the journal shows dev ran sudo vim
  /etc/nginx/nginx.conf at 17:29". argza reads journal files itself (no journalctl) and trusts only lines
  journald recorded from the real sudo program, so a line forged with `logger` or a copied `~/sudo` can't frame a colleague; auth.log is the
  fallback. `argza rules` shows "8 of 10 rules
  kept". It never blocks anything.
- **Doors left open:** databases/caches and the Docker API reachable from the network (including Docker
  publishing past ufw), no firewall, password or root SSH (including the cloud-init drop-in that silently
  overrides your config), automatic security updates off, a reboot pending, an end-of-life OS, world-readable
  `.env` files and keys, chmod-777 app folders, docker-group users.
- **Who and what is new:** **a login from an address never seen before** (once per person and address, no noise),
  **new user accounts**, and a "what changed since day one" report: accounts, admins, open ports, enabled services,
  disks, scheduled jobs, packages, SSH and firewall settings, kernel.
- **Signs someone is already in:** extra UID-0 accounts, crypto-miner processes or binaries running from
  /tmp, **any process burning several cores for 10+ minutes (named, with its user and container, whatever it
  calls itself)**, **programs disguised as kernel threads**, **processes hidden behind a mount over /proc**,
  `ld.so.preload` hooks and services that run from temp or hidden folders, cron jobs (including hidden ones and
  cron.hourly scripts) that download and run scripts, **system accounts given a login shell**, **SSH keys added to
  any account** (needs deep mode: `sudo argza start --deep`), **password changes**, half-broken package installs that silently stop security updates.
- **The kernel itself:** **the module loader or crash handler pointed at another program** (how kernel exploits
  and container escapes get root) and **kernel modules hidden from the module list** (rootkits).
- **The guard itself:** argza restarts however often it is killed, **sends "argza was stopped" before it goes**
  (unless it's a reboot or an upgrade), and the optional heartbeat turns into a failure when alerts can't get out.
  It runs as an unprivileged, sandboxed user and refuses to read or write its files through symlinks.

## Use it
```
argza                         # a menu: scan, fix, set up, watch, status
sudo argza setup              # 7 questions so the checks fit THIS server (cloud firewall? backups? when to wake you?)
argza scan [--all]            # health grade, a map of the server, problems ranked; --json for machines, --plain for logs
argza explain SSH-0001        # one problem in full: what, why, the exact fix, how to check, how to undo
sudo argza fix [ID]           # guided fixes: shows each command and runs it only after your yes, then re-checks
sudo argza start              # install the hardened service and start watching (sudo argza stop to turn off)
sudo argza status             # "on duty · last check 2 s ago · nothing needs your attention"
sudo argza changes [week]     # what changed since day one (or last week)
sudo argza test-alert         # send a test message to your phone/Slack/Discord
argza mcp                     # read-only MCP server so AI assistants can ask about the server
```

**It fits your server.** `setup` detects what runs there (web, database, Docker) and asks what it can't see from
inside: a cloud firewall in front of it, how it's backed up, when alerts may wake you. Checks adapt and always say
why ("you said a cloud firewall protects this server: check this port is closed there"). Nothing is silently hidden:
`ignore = <ID> <reason>` in `/etc/argza/profile.conf` turns a finding into a noted pass, never removes it.

**Quiet when nothing is wrong.** Quiet hours hold everything but critical problems until morning, then send one "while you
slept" summary. A daily "all quiet" message tells you it's on duty. An optional heartbeat URL (e.g. healthchecks.io)
alerts you from the outside if the whole server goes silent.

Alerts go to Slack, Discord, Telegram, ntfy or any webhook (`/etc/argza/alerts.conf`, root-only, delivered to the
service as a systemd credential) and always to the journal, with fields you can filter on:

```
journalctl -u argza -f                                  # live
journalctl -u argza ARGZA_SEVERITY=critical          # only critical
journalctl -u argza ARGZA_CHECK=AUTH-0001 -o json    # every new-address login, as JSON
journalctl MESSAGE_ID=634112b3a2db40bf93609d576a0fe598     # every problem that opened (fixed IDs per event type)
```

**For AI assistants (MCP, read-only, stdio):** `summary`, `list_findings`, `get_finding`, `get_timeline` (what opened,
got worse or was fixed since N hours), `get_changes` (since day one or last week) and `self_check` (is the watcher
on duty, what it can't see). Text taken from the server is returned in fields marked `untrusted_`, secrets redacted.

## Always on, never in the way
Measured on a real Ubuntu 24.04 VM (real kernel, systemd and ext4 disk) by `test/vm.sh` and `test/vm-new.sh`:

| what happened on the server | alert arrived in |
|---|---|
| disk filled past 90% | 0.7 s |
| a process was OOM-killed | 1.9 s |
| SSH password login turned on | 1.5 s (file-change events) |
| backdoor UID-0 account added, then a second one | 1.6 s each (each its own alert) |
| Redis port opened to the network | 5.0 s (includes the test server's own start-up) |
| port closed / disk freed ("fixed") | 3.8 s / 1.7 s |
| a new user account was created | 0.6 s |
| a service failed / was repaired | 0.8 s / 1.9 s |
| an important service stopped (cron) | 1.7 s, as CRITICAL |
| a service started crash-looping | 1.9 s |
| a login from a new address | 7.1 s (the same address again: no alert) |
| disk filling at ~170 MB/min | "full in about 47 min", 2.5 min after it started |

| footprint | |
|---|---|
| memory | ~6–12 MB (hard cap 64 MB) |
| CPU | ~0.3 % of one core (cap 10 %) |
| state on disk | ~30 KB (capped ~2 MB) |
| systemd sandbox exposure | 2.0 (2.3 with --deep; 0 = locked down, 10 = exposed) |
| hangs / crashes | watchdog + restart; kill -9 → back in 10 s |

Alerts fire on change only (new, fixed, and a daily reminder for open high/critical problems), never on an
inconclusive check. The first start and every restart send one grouped message, not one per problem, and
open problems are remembered across restarts and upgrades. Per channel there is a bounded queue and a
20/minute cap (critical alerts are never capped).

## Safe by construction (each promise is tested)
- `scan`, `watch`, `explain`, `status` and `mcp` only read; only `argza fix` changes anything, running
  exactly the command it showed you, after you say yes
- scanning and watching never start another program (verified with strace) and open no listening port;
  service states are read from systemd over its read-only D-Bus interface
- never opens secret files (.env, keys, shell history): only their permissions are read
- redacts secrets from every output (text, JSON, MCP, alerts); a planted-secret corpus must never appear
- `scan` and `mcp` make no network calls; `watch` only talks to the alert URLs you configure, which are
  never logged. Alerts contain the problem, a short summary (which can include a user name, a login's
  source IP or a path) and the first fix command: on public ntfy.sh, anyone with your topic name can read
  them, so pick a long random topic or use your own server
- runs as its own system user (no login, no home) with no capabilities (`--deep` adds read-only access to
  root-only files), single static binary, reproducible build
- zero telemetry: argza never phones home

## Uninstall

```sh
sudo argza uninstall            # shows exactly what it deletes, then asks; keeps your settings and history
sudo argza uninstall --purge    # also deletes /etc/argza (alert channels), /var/lib/argza and the argza user
```

It deletes only files argza can prove it wrote: a service file or binary you wrote yourself is listed as kept,
never removed. Installed from the package? It tidies up its own files and then tells you the last step
(`sudo apt remove argza` or `sudo dnf remove argza`). In scripts, add `--yes`.

## Status
v0.1 development. `test/run.sh` passes on amd64 and arm64 against Ubuntu 24.04/22.04, Debian 12, Rocky 9,
Alma 9, Amazon Linux 2023, Alpine 3.21 and Fedora 41, plus deliberately misconfigured Ubuntu and Rocky images
scanned as root and as an unprivileged user; `test/watch.sh` tests the service on a real systemd machine.
Not yet covered: a cloud VM (systemd credentials can't be tested inside Docker), signed releases.

See `DESIGN.md` for the plan and `research/` for the sources behind every check.

## License
Apache-2.0 (see `LICENSE` and `NOTICE`). Security promises and how to verify a release: `SECURITY.md`.
