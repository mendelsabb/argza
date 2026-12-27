# Changelog

## 0.1.3

- `argza scan --security`: a focused view of just the breach and exposure checks (signs of attack, SSH,
  accounts, firewall, open ports, readable secrets, persistence, updates), with its own grade and exit
  code - for "is this box safe right now?" without the rest of the health report.
- Secrets: the readable-secrets check now also catches world-readable crypto wallets and keystores
  (`wallet.dat`, `*.keystore`, geth `UTC--*` keys, `*.mnemonic` / `*.seed`) and cloud, registry and IaC
  credentials (`~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, gcloud ADC, `*.kubeconfig`,
  `.npmrc`, `.pypirc`, `.dockercfg`, `.terraformrc`). Still metadata-only: it checks permissions, never
  opens the files.

## 0.1.2

- Signs of attack: argza now reads each process's real program file (`/proc/PID/exe`, which the kernel sets
  and a process can't forge), so a miner that renames itself after a kernel thread or an ordinary service —
  while running from `/tmp`, `/var/tmp` or `/dev/shm` — is caught even when its name and command line lie.
  A binary deleted from a temp folder while still running is flagged too; a normal daemon running its old
  file after a package upgrade is not. Fires under `sudo argza scan` (the unprivileged 24/7 watcher can't
  read other users' exe links, so not yet in the service).

## 0.1.1

- `sudo argza start [--deep]` / `sudo argza stop`: turn 24/7 watching on or off in one command (installs the
  service, enables and restarts it, shows status and where alerts go). Every hint now points at it.
- Quieter installer: no dpkg progress or needrestart noise (the full log is shown if apt fails).
- New-user alert advice also looks in `/var/log/secure` (Red Hat family servers have no auth.log).
- Honest footprint: about 10 MB of memory (measured), hard cap still 64 MB.
- README: the real install line, what the installer does, how to read it first.
- Tested from argza.com on fresh Ubuntu 24.04, Debian 12 and Rocky Linux 9 (SELinux enforcing, no denials).

## 0.1.0 (first public release)

- `argza scan`: 56 checks for the gaps that take Linux servers down or let attackers in (disks, memory,
  services, containers, ports, SSH, accounts, sudo, firewall, updates, certificates, backups, cron, persistence),
  each with why it matters, the first command to look, and the fix.
- `argza watch` (systemd service): fast probes every 2 s, config changes in about 2 s, full scan every 10 min;
  alerts to ntfy, Slack, Discord, Telegram or a JSON webhook; quiet hours and a daily summary for non-urgent findings.
- Team rules (`/etc/argza/rules.conf`): ready-made packs, allowed exceptions with an end date, managed files,
  change windows, and who ran the sudo command behind a change (from the systemd journal, forged lines ignored).
- `argza mcp`: a read-only MCP server for AI assistants; host text is labelled untrusted.
- Signed releases (Sigstore), SBOM, build provenance; apt and dnf packages.
